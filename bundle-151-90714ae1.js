/* softdreams bundle 3.84 (151) */

/* auth.js */
/* Soft Dreams POS — manager sign-in against the server (Firebase Auth).
   Nothing about the manager password is ever stored in the app: the app keeps
   only the session the server hands back, and it expires. */
(function () {
  'use strict';
  var CFG = { apiKey: 'AIzaSyBM8IZkoc65jx7n80N8hJyu2YAGdfUQUfA', projectId: 'soft-dreams-store' };
  var OWNER='sVtNESEGNfcgskbSwL5QmEZVUek2';
  function isOwnerToken(token,checkTime){
    try{
      var p=String(token||'').split('.');if(p.length!==3||!p[2])return false;
      var v=JSON.parse(atob(p[1].replace(/-/g,'+').replace(/_/g,'/')));
      return v.sub===OWNER&&v.user_id===OWNER&&v.aud===CFG.projectId&&v.iss==='https://securetoken.google.com/'+CFG.projectId&&(!checkTime||(Number.isFinite(v.exp)&&v.exp*1000>Date.now()));
    }catch(e){return false;}
  }
  var IDT = 'https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + CFG.apiKey;
  var LOCK_KEY = 'pos.authLock';

  function lock() { try { return JSON.parse(localStorage.getItem(LOCK_KEY) || 'null') || { n: 0, until: 0 }; } catch (e) { return { n: 0, until: 0 }; } }
  function setLock(v) { try { localStorage.setItem(LOCK_KEY, JSON.stringify(v)); } catch (e) { } }
  function lockedFor() { var l = lock(); return Math.max(0, Math.ceil((Number(l.until || 0) - Date.now()) / 60000)); }
  function recordFail() {
    var l = lock(), n = Number(l.n || 0) + 1;
    if (n >= 5) { setLock({ n: 0, until: Date.now() + 5 * 60000 }); return 5; }
    setLock({ n: n, until: l.until || 0 });
    return 5 - n;
  }
  function clearLock() { setLock({ n: 0, until: 0 }); }

  function signIn(mail, pass) {
    var wait = lockedFor();
    if (wait > 0) return Promise.resolve({ ok: false, code: 'LOCKED', minutes: wait });
    if (!navigator.onLine) return Promise.resolve({ ok: false, code: 'OFFLINE' });
    return fetch(IDT, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: String(mail || '').trim(), password: String(pass || ''), returnSecureToken: true })
    }).then(function (r) {
      return r.json().then(function (j) {
        if (!r.ok) {
          var code = (j && j.error && j.error.message) || 'FAILED';
          var left = recordFail();
          return { ok: false, code: code, left: left };
        }
        if(j.localId!==OWNER||!isOwnerToken(j.idToken,true)){recordFail();return {ok:false,code:'NOT_OWNER'};}
        clearLock();
        return { ok: true, email: j.email, idToken: j.idToken, refreshToken: j.refreshToken, localId: j.localId, expiresIn: Number(j.expiresIn || 3600) };
      });
    }).catch(function () { return { ok: false, code: 'NETWORK' }; });
  }
  /* a fresh id token from the stored refresh token; the password is never kept */
  function refresh(refreshToken) {
    if (!refreshToken) return Promise.resolve(null);
    return fetch('https://securetoken.googleapis.com/v1/token?key=' + CFG.apiKey, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'grant_type=refresh_token&refresh_token=' + encodeURIComponent(refreshToken)
    }).then(function (r) { return r.json().then(function (j) { return r.ok&&j.user_id===OWNER&&isOwnerToken(j.id_token,true) ? { idToken: j.id_token, refreshToken: j.refresh_token || refreshToken, expiresIn: Number(j.expires_in || 3600) } : null; }); })
      .catch(function () { return null; });
  }
  window.SDAuth = { signIn: signIn, refresh: refresh, lockedFor: lockedFor, clearLock: clearLock, isOwnerToken:isOwnerToken, config: CFG };
})();

/* crypto.js */
/* Soft Dreams POS — تشفير البيانات على الموبايل.
   ChaCha20 للتشفير و HMAC-SHA256 للتأكد إن البيانات ما اتغيرتش، والاتنين مكتوبين هنا
   عشان يشتغلوا من غير أي مكتبة برّه ومن غير إنترنت. */
(function () {
  'use strict';

  /* ---------- SHA-256 ---------- */
  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function sha256(bytes) {
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var l = bytes.length, withPad = ((l + 9 + 63) >> 6) << 6;
    var m = new Uint8Array(withPad);
    m.set(bytes); m[l] = 0x80;
    var bits = l * 8;
    m[withPad - 4] = (bits >>> 24) & 255; m[withPad - 3] = (bits >>> 16) & 255;
    m[withPad - 2] = (bits >>> 8) & 255; m[withPad - 1] = bits & 255;
    var w = new Int32Array(64);
    for (var off = 0; off < withPad; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = (m[off + i * 4] << 24) | (m[off + i * 4 + 1] << 16) | (m[off + i * 4 + 2] << 8) | m[off + i * 4 + 3];
      for (i = 16; i < 64; i++) {
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K256[i] + w[i]) | 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    var out = new Uint8Array(32);
    for (i = 0; i < 8; i++) { out[i * 4] = (H[i] >>> 24) & 255; out[i * 4 + 1] = (H[i] >>> 16) & 255; out[i * 4 + 2] = (H[i] >>> 8) & 255; out[i * 4 + 3] = H[i] & 255; }
    return out;
  }

  /* ---------- HMAC-SHA256 ---------- */
  function hmac(keyBytes, msg) {
    var key = keyBytes;
    if (key.length > 64) key = sha256(key);
    var ipad = new Uint8Array(64), opad = new Uint8Array(64);
    for (var i = 0; i < 64; i++) { ipad[i] = (key[i] || 0) ^ 0x36; opad[i] = (key[i] || 0) ^ 0x5c; }
    var inner = sha256(concat(ipad, msg));
    return sha256(concat(opad, inner));
  }

  function concat(a, b) {
    var o = new Uint8Array(a.length + b.length);
    o.set(a); o.set(b, a.length); return o;
  }

  /* ---------- ChaCha20 ---------- */
  function rotl(v, n) { return ((v << n) | (v >>> (32 - n))) >>> 0; }

  function quarter(s, a, b, c, d) {
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 7);
  }

  function block(key, nonce, counter) {
    var st = new Uint32Array(16);
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (var i = 0; i < 8; i++) st[4 + i] = (key[i * 4] | (key[i * 4 + 1] << 8) | (key[i * 4 + 2] << 16) | (key[i * 4 + 3] << 24)) >>> 0;
    st[12] = counter >>> 0;
    for (i = 0; i < 3; i++) st[13 + i] = (nonce[i * 4] | (nonce[i * 4 + 1] << 8) | (nonce[i * 4 + 2] << 16) | (nonce[i * 4 + 3] << 24)) >>> 0;
    var x = new Uint32Array(st);
    for (i = 0; i < 10; i++) {
      quarter(x, 0, 4, 8, 12); quarter(x, 1, 5, 9, 13); quarter(x, 2, 6, 10, 14); quarter(x, 3, 7, 11, 15);
      quarter(x, 0, 5, 10, 15); quarter(x, 1, 6, 11, 12); quarter(x, 2, 7, 8, 13); quarter(x, 3, 4, 9, 14);
    }
    var out = new Uint8Array(64);
    for (i = 0; i < 16; i++) {
      var v = (x[i] + st[i]) >>> 0;
      out[i * 4] = v & 255; out[i * 4 + 1] = (v >>> 8) & 255; out[i * 4 + 2] = (v >>> 16) & 255; out[i * 4 + 3] = (v >>> 24) & 255;
    }
    return out;
  }

  function chacha20(key, nonce, data) {
    var out = new Uint8Array(data.length);
    for (var off = 0, c = 1; off < data.length; off += 64, c++) {
      var ks = block(key, nonce, c);
      for (var i = 0; i < 64 && off + i < data.length; i++) out[off + i] = data[off + i] ^ ks[i];
    }
    return out;
  }

  /* ---------- base64 / utf8 ---------- */
  function utf8(s) {
    var out = [], i, c;
    for (i = 0; i < s.length; i++) {
      c = s.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else if (c < 0xd800 || c >= 0xe000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      else { i++; var c2 = 0x10000 + (((c & 0x3ff) << 10) | (s.charCodeAt(i) & 0x3ff)); out.push(0xf0 | (c2 >> 18), 0x80 | ((c2 >> 12) & 63), 0x80 | ((c2 >> 6) & 63), 0x80 | (c2 & 63)); }
    }
    return new Uint8Array(out);
  }
  function fromUtf8(b) {
    var s = '', i = 0;
    while (i < b.length) {
      var c = b[i++];
      if (c < 0x80) s += String.fromCharCode(c);
      else if (c < 0xe0) s += String.fromCharCode(((c & 31) << 6) | (b[i++] & 63));
      else if (c < 0xf0) s += String.fromCharCode(((c & 15) << 12) | ((b[i++] & 63) << 6) | (b[i++] & 63));
      else {
        var cp = ((c & 7) << 18) | ((b[i++] & 63) << 12) | ((b[i++] & 63) << 6) | (b[i++] & 63);
        cp -= 0x10000; s += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 1023));
      }
    }
    return s;
  }
  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function toB64(b) {
    var s = '', i;
    for (i = 0; i < b.length; i += 3) {
      var n = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
      s += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + (i + 1 < b.length ? B64[(n >> 6) & 63] : '=') + (i + 2 < b.length ? B64[n & 63] : '=');
    }
    return s;
  }
  function fromB64(s) {
    var out = [], i, n;
    s = String(s || '').replace(/[^A-Za-z0-9+/=]/g, '');
    for (i = 0; i < s.length; i += 4) {
      n = (B64.indexOf(s[i]) << 18) | (B64.indexOf(s[i + 1]) << 12) | ((B64.indexOf(s[i + 2]) & 63) << 6) | (B64.indexOf(s[i + 3]) & 63);
      out.push((n >> 16) & 255);
      if (s[i + 2] !== '=') out.push((n >> 8) & 255);
      if (s[i + 3] !== '=') out.push(n & 255);
    }
    return new Uint8Array(out);
  }

  /* ---------- the envelope: nonce | ciphertext | tag ---------- */
  function randomBytes(n) {
    var b = new Uint8Array(n);
    if (window.crypto && window.crypto.getRandomValues) { window.crypto.getRandomValues(b); return b; }
    for (var i = 0; i < n; i++) b[i] = Math.floor(Math.random() * 256);
    return b;
  }

  function encrypt(key, plainText) {
    var nonce = randomBytes(12);
    var ct = chacha20(key, nonce, utf8(plainText));
    var tag = hmac(key, concat(nonce, ct)).slice(0, 16);
    return toB64(concat(concat(nonce, ct), tag));
  }

  function decrypt(key, blob) {
    var raw = fromB64(blob);
    if (raw.length < 29) return null;
    var nonce = raw.slice(0, 12), ct = raw.slice(12, raw.length - 16), tag = raw.slice(raw.length - 16);
    var want = hmac(key, concat(nonce, ct)).slice(0, 16);
    for (var i = 0; i < 16; i++) if (want[i] !== tag[i]) return null;   /* data changed under us */
    return fromUtf8(chacha20(key, nonce, ct));
  }

  window.CRYPTO = {
    sha256: sha256, hmac: hmac, chacha20: chacha20, block: block,
    encrypt: encrypt, decrypt: decrypt, toB64: toB64, fromB64: fromB64,
    utf8: utf8, fromUtf8: fromUtf8, randomBytes: randomBytes
  };
})();

/* app.js */
/* Soft Dreams POS — core: storage, money, dates, barcode, printing */
(function () {
  'use strict';
  var K = { products: 'pos.products', sales: 'pos.sales', purchases: 'pos.purchases', expenses: 'pos.expenses', settings: 'pos.settings', seq: 'pos.seq', ledger: 'pos.ledger', returns: 'pos.returns', quotes: 'pos.quotes', customers: 'pos.customers', archives: 'pos.archives', shifts: 'pos.shifts', users: 'pos.users', vouchers: 'pos.vouchers', suppliers: 'pos.suppliers', purchaseReturns: 'pos.purchasereturns', employees: 'pos.employees', payroll: 'pos.payroll', advances: 'pos.advances', holds: 'pos.holds' };

  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function uid(n) { var s = '', a = 'abcdefghijkmnpqrstuvwxyz23456789'; for (var i = 0; i < (n || 10); i++) s += a[Math.floor(Math.random() * a.length)]; return s; }
  /* ---------- encryption at rest ----------
     Everything that reaches the phone's storage goes through these two functions,
     so one place decides whether it is encrypted. The key never leaves the device:
     on Android it is wrapped by the Android Keystore; in a browser it is kept
     beside the data (obfuscation, not real protection) so the desktop build works. */
  var ENC_PREFIX = 'ENC1:';
  var DATA_KEY = null;
  var STORE_PROBLEM = '';
  var BROKEN = {}, SAVE_FAILED = 0;
  /* v2.2: one place for the version the splash screen and the build both read */
  /* 118: رقم النسخة بقى في مكان واحد بس — أي بناء بيعدّل السطر ده لوحده */
  var APP_VER = { name: '3.84', code: 151 };
  var POS_VER = APP_VER;
  /* رقم النسخة اللي بتتعرض في شاشة «المزيد» — بيتكتب وقت البناء من AndroidManifest
     بتاع نفس الـAPK، والبناء بيفشل لو مش مطابق للي في الملف الموقّع. */
  var BUILD_VER = APP_VER;

  function dataKey() {
    if (DATA_KEY) return DATA_KEY;
    if (!window.CRYPTO) return null;
    if (window.Android) {
      try {
        var b = window.Android.cryptoKey && window.Android.cryptoKey();
        if (b) { var key=window.CRYPTO.fromB64(b); if(key.length===32){DATA_KEY=key;return DATA_KEY;} }
      } catch (e) { }
      return null;
    }
    try {
      var raw = localStorage.getItem('pos.device.key');
      if (raw) { DATA_KEY = window.CRYPTO.fromB64(raw); return DATA_KEY; }
      var k = window.CRYPTO.randomBytes(32);
      localStorage.setItem('pos.device.key', window.CRYPTO.toB64(k));
      DATA_KEY = k;
      return DATA_KEY;
    } catch (e) { return null; }
  }

  function encOn() { return !!dataKey(); }

  var lastSaved = Object.create(null);
  var RECOVER_WARN = '';
  var RECOVERED = Object.create(null);   /* كتب اترجعت من أجزاء قديمة عند التحميل */
  var PERIOD_FIXED = 0;
  var restoreReport = { undated: 0, skipped: {}, skippedTotal: 0 };
  function noteBroken(k) { STORE_PROBLEM=k;BROKEN[k]=1; }
  /* حارس المساحة: بنقيس قبل ما نكتب. لو الحجم مش داخل، بنوقف برسالة واضحة
     بدل ما نبدأ الكتابة ونقع في نصها. السقف المقيس 5,237,773 حرف، والهامش للأمان. */
  var LS_BUDGET = 4700000;
  function lsUsage() {
    var t = 0;
    try { for (var i = 0; i < localStorage.length; i++) { var k = localStorage.key(i); t += k.length + String(localStorage.getItem(k) || '').length; } } catch (e) { }
    return t;
  }
  function jset(k,v) {
    if(STORE_PROBLEM || !READY){SAVE_FAILED++;return false;}
    try {
      var json=JSON.stringify(v), key=dataKey();
      if(lastSaved[k]===json)return true;
      if(!key)throw Error('key');
      var val='POSL:'+versionOf(overlay[k])+':'+CRYPTO.encrypt(key,json);
      var old=0; try{ old=String(localStorage.getItem(k)||'').length; }catch(e){}
      if(lsUsage()-old+val.length>LS_BUDGET){ var se=Error('space'); se.code='space'; throw se; }
      localStorage.setItem(k, val);
      lastSaved[k]=json;
      return true;
    }catch(e){
      if(e&&e.code==='space')toast('مساحة التخزين قربت تخلص — الحفظ وقف قبل ما يبدأ، والبيانات زي ما هي.');
      else if(!SAVE_FAILED)toast('الحفظ ما تمش. راجع مساحة التخزين.');
      SAVE_FAILED++;return false;
    }
  }
  /* رقم النسخة على شاشة الافتتاح بييجي من نفس مكان رقم النسخة، مش مكتوب تاني */
  try{ var _sv=document.getElementById('splashVer'); if(_sv) _sv.textContent='النسخة ' + POS_VER.name; }catch(e){}
  /* السنة على شاشة الافتتاح من ساعة الجهاز، ومكتوبة في الصفحة كأساس لو السكربت اتأخر */
  try{ var _sy=document.getElementById('splashYear'); if(_sy) _sy.textContent=String(new Date().getFullYear()).replace(/[0-9]/g,function(d){return '٠١٢٣٤٥٦٧٨٩'[+d];}); }catch(e){}
  var READY=false, appUnlocked=false, syncMeta=Object.create(null);
  function lockApp(){appUnlocked=false;}
  function unlockApp(){appUnlocked=true;}
  function unlocked(){return READY && !STORE_PROBLEM && (S.settings.requireAppLock!==true||appUnlocked);}
  function managerUnlocked(){return unlocked()&&appUnlocked&&sessionValid()&&S.session.role==='manager';}
  var chunks = new Set(['sales','purchases','expenses','ledger','vouchers','payroll','returns','quotes','products']);
  var savedFields=Object.keys(K).concat('session');
  function storageKey(k){return k==='session'?'pos.session':K[k];}
  function bookDefault(k){return k==='settings'?defaultSettings():k==='seq'?{sale:1,purchase:1,label:1}:k==='session'?null:k==='archives'?{}:[];}
  var worker, workerCalls=Object.create(null), workerSequence=0;
  function offThread(op, args) {
    return new Promise(function(resolve,reject){
      try {
        if(!worker){
          worker=new Worker('books-worker.js');
          worker.onmessage=function(e){var v=e.data, p=workerCalls[v.id];if(!p)return;delete workerCalls[v.id];clearTimeout(p[2]);if(v.error)p[1](Error(v.error));else p[0](v.value);};
          worker.onerror=function(){Object.keys(workerCalls).forEach(function(id){var p=workerCalls[id];clearTimeout(p[2]);p[1](Error('worker'));delete workerCalls[id];});worker.terminate();worker=null;};
        }
        var id=++workerSequence, tm=setTimeout(function(){delete workerCalls[id];reject(Error('worker timeout'));},60000);
        workerCalls[id]=[resolve,reject,tm];worker.postMessage({id:id,op:op,args:args});
      }catch(e){reject(e);}
    });
  }
  var bookDb, overlay=Object.create(null), transactionBusy=false;
  function openBookDB(){
    if(!bookDb)bookDb=new Promise(function(resolve,reject){var q=indexedDB.open('pos-atomic-books',1);
      q.onupgradeneeded=function(){q.result.createObjectStore('data');};q.onsuccess=function(){resolve(q.result);};q.onerror=function(){reject(q.error);};});
    return bookDb;
  }
  function readOverlay(){return openBookDB().then(function(db){return new Promise(function(resolve,reject){
    var t=db.transaction('data','readonly'),q=t.objectStore('data').openCursor();
    q.onsuccess=function(){var c=q.result;if(c){overlay[c.key]=c.value;c.continue();}};
    t.oncomplete=resolve;t.onerror=t.onabort=function(){reject(t.error||Error('books read'));};
  });});}
  function persistAtomic(entries){return offThread('encode',[dataKey(),entries,CRYPTO.toB64(CRYPTO.randomBytes(18))]).then(function(encoded){
    return openBookDB().then(function(db){return new Promise(function(resolve,reject){
      var t=db.transaction('data','readwrite'), st=t.objectStore('data');
      try{encoded.forEach(function(row){st.put(row[1],row[0]);});}catch(e){t.abort();reject(e);return;}
      t.oncomplete=function(){encoded.forEach(function(row,i){overlay[row[0]]=row[1];lastSaved[row[0]]=JSON.stringify(entries[i][1]);});resolve(true);};
      t.onerror=t.onabort=function(){reject(t.error||Error('books write'));};
    });});
  });}
  function versionOf(v){return typeof v==='string'&&v.indexOf('POS2:')===0?v.split(':',3)[1]:'';}
  function persisted(k){
    window.__pc=(window.__pc||0)+1;
    try{
      var local=localStorage.getItem(k), atom=overlay[k];
      var savedAfter=local && local.indexOf('POSL:'+versionOf(atom)+':')===0;
      var raw=atom&&!savedAfter?atom:local;
      if(raw===null)return Promise.resolve(undefined);
      return offThread('decode',[dataKey(),raw]).then(function(o){lastSaved[k]=o.raw;return o.value;}).catch(function(){noteBroken(k);});
    }catch(e){noteBroken(k);return Promise.resolve(undefined);}
  }
  /* ---------- فحص وإعادة بناء أجزاء المنتجات (build 108) ----------
     بيقرا كل حاجة الأول: meta، والأجزاء الموجودة (من الموبايل أو من atom
     الـIndexedDB)، والمفتاح القديم pos.products. وبعدين بيحسب إذا كانت
     الأجزاء الناقصة بادئة متصلة وأن المفتاح القديم بيتقاطع مع الأجزاء
     الموجودة بنفس الترتيب (بالـid). مفيش كتابة قبل كل ده. */
  function productsPlan() {
    var key = storageKey('products');
    var plan = { key: key, chunk: CHUNK, meta: null, present: [], missing: [], legacyLen: null,
                 firstPresent: null, expected: {}, overlap: null, ok: false, why: '' };
    return readOverlay().then(function () {
      return persisted(key + '.meta').then(function (m) {
        plan.meta = (m && typeof m === 'object' && Number.isFinite(num(m.n)) && Number.isFinite(num(m.len)))
          ? { n: num(m.n), len: num(m.len) } : null;
      }, function () { plan.meta = null; });
    }).then(function () {
      if (!plan.meta) { plan.why = 'nometa'; return; }
      var n = plan.meta.n, len = plan.meta.len;
      for (var i = 0; i < n; i++) plan.expected[i] = Math.min(plan.chunk, len - i * plan.chunk);
      var p = Promise.resolve();
      for (var j = 0; j < n; j++) (function (j) {
        p = p.then(function () {
          var ck = chunkName(key, j);
          function localArr() { return persisted(ck).then(function (v) { return Array.isArray(v) ? v : null; }, function () { return null; }); }
          function atomArr() {
            var a = overlay[ck];
            if (!a) return Promise.resolve(null);
            return offThread('decode', [dataKey(), a]).then(function (o) { return Array.isArray(o.value) ? o.value : null; }, function () { return null; });
          }
          return localArr().then(function (a) { return a || atomArr(); }).then(function (arr) {
            if (arr) plan.present.push({ i: j, arr: arr, len: arr.length });
            else plan.missing.push(j);
          });
        });
      })(j);
      return p;
    }).then(function () {
      if (!localStorage.getItem(key)) { plan.legacyLen = null; return; }
      return persisted(key).then(function (v) {
        plan.legacy = Array.isArray(v) ? v : null;
        plan.legacyLen = plan.legacy ? plan.legacy.length : -1;
      }, function () { plan.legacyLen = -1; });
    }).then(function () {
      if (!plan.meta) return plan;
      if (!plan.present.length) { plan.why = 'nopresent'; return plan; }
      plan.present.sort(function (a, b) { return a.i - b.i; });
      plan.firstPresent = plan.present[0].i;
      var bad = plan.missing.filter(function (i) { return i >= plan.firstPresent; });
      if (bad.length) { plan.why = 'gap:' + bad.join(','); return plan; }
      var wrong = plan.present.filter(function (c) { return c.len !== plan.expected[c.i]; });
      if (wrong.length) { plan.why = 'size:' + wrong.map(function (c) { return c.i + '=' + c.len + '/' + plan.expected[c.i]; }).join(','); return plan; }
      if (!plan.legacy) { plan.why = 'nolegacy'; return plan; }
      var start = plan.firstPresent * plan.chunk;
      if (plan.legacyLen < start) { plan.why = 'legacyshort'; return plan; }
      if (plan.legacyLen > plan.meta.len) { plan.why = 'legacylong'; return plan; }
      /* التقاطع: المفتاح القديم من start لحد آخر عنصر عنده، مقابل الجزء اللي بيغطي نفس المدى */
      var cover = null;
      for (var q = 0; q < plan.present.length; q++) {
        var c = plan.present[q];
        if (c.i * plan.chunk <= start && start < (c.i + 1) * plan.chunk) { cover = c; break; }
      }
      if (!cover) { plan.why = 'nocover'; return plan; }
      var off = start - cover.i * plan.chunk, cmp = 0, mis = [];
      var coverEnd = Math.min(plan.legacyLen - 1, (cover.i + 1) * plan.chunk - 1);
      for (var j = start; j <= coverEnd; j++) {
        var a = plan.legacy[j], b = cover.arr[j - cover.i * plan.chunk];
        var ai = a && a.id, bi = b && b.id;
        cmp++;
        if (ai !== bi) { mis.push(j + (ai ? '(' + ai + ')' : '') + '≠' + (bi || '—')); if (mis.length >= 5) break; }
      }
      plan.overlap = { from: start, to: coverEnd, compared: cmp, mismatches: mis };
      if (mis.length) { plan.why = 'misaligned'; return plan; }
      plan.ok = true;
      return plan;
    }).catch(function (e) { plan.why = 'error:' + (e && e.message); return plan; });
  }

  /* ---------- 109: النسخة المحمية + التراجع في قاعدة لوحدها ----------
     مش في localStorage: المساحة هناك هي اللي ضاقت في 108. */
  function undoDb() {
    return new Promise(function (resolve, reject) {
      var q = indexedDB.open('pos-repair-undo', 1);
      q.onupgradeneeded = function () { q.result.createObjectStore('data'); };
      q.onsuccess = function () { resolve(q.result); };
      q.onerror = function () { reject(q.error || Error('undo db')); };
    });
  }
  function idbPut(key, val) {
    return undoDb().then(function (db) {
      return new Promise(function (res, rej) {
        var t = db.transaction('data', 'readwrite');
        t.objectStore('data').put(val, key);
        t.oncomplete = function () { res(true); };
        t.onerror = t.onabort = function () { rej(t.error || Error('undo write')); };
      });
    });
  }
  function idbGet(key) {
    return undoDb().then(function (db) {
      return new Promise(function (res, rej) {
        var t = db.transaction('data', 'readonly'), q = t.objectStore('data').get(key);
        q.onsuccess = function () { res(q.result === undefined ? null : q.result); };
        t.onerror = t.onabort = function () { rej(t.error || Error('undo read')); };
      });
    });
  }
  function atomDelete(keys) {
    return openBookDB().then(function (db) {
      return new Promise(function (res, rej) {
        var t = db.transaction('data', 'readwrite'), st = t.objectStore('data');
        keys.forEach(function (k) { try { st.delete(k); } catch (e) { } delete overlay[k]; });
        t.oncomplete = function () { res(true); };
        t.onerror = t.onabort = function () { rej(t.error || Error('atom delete')); };
      });
    });
  }
  function headroom(bytes) {
    var k = 'pos.probe.' + Date.now(), s = '';
    try { s = new Array(Math.max(1, bytes) + 1).join('x'); } catch (e) { }
    try { localStorage.setItem(k, s); localStorage.removeItem(k); return { ok: true, bytes: bytes }; }
    catch (e) { try { localStorage.removeItem(k); } catch (e2) { } return { ok: false, name: e && e.name, msg: e && e.message, bytes: bytes }; }
  }
  function localUsage() {
    var t = 0;
    try { for (var i = 0; i < localStorage.length; i++) { var k = localStorage.key(i); t += (k.length + String(localStorage.getItem(k) || '').length) * 2; } } catch (e) { }
    return t;
  }
  function errName(e) { return e ? ((e.name || 'Error') + (e.message ? ': ' + e.message : '')) : 'unknown'; }
  function mb(b) { return (Math.round(Number(b || 0) / 104857.6) / 10) + ' MB'; }

  /* الترتيب: فحص → نسخة محمية في IndexedDB ونتأكد إنها اتقرأت زي ما هي → مسح المفتاح
     القديم → كتابة الأجزاء atoms على دفعات → تحقق → قياس المساحة.
     أي فشل بعد مسح المفتاح بيرجّعه من النسخة المحمية قبل أي حاجة تانية. */
  function rebuildProducts() {
    var st = { step: '', freed: false, restored: false, written: [], usageBefore: 0, usageAfter: 0 };
    return productsPlan().then(function (plan) {
      if (!plan.ok) return { ok: false, code: plan.why || 'notok', plan: plan, st: st };
      var key = plan.key, n = plan.meta.n, total = plan.meta.len;
      st.usageBefore = localUsage();
      var legacyRaw = null;
      try { legacyRaw = localStorage.getItem(key); } catch (e) { }
      st.step = 'protect';
      /* 3) نسخة محمية + تحقق من قراءتها */
      return idbPut('legacy', { at: Date.now(), raw: legacyRaw, len: legacyRaw ? legacyRaw.length : 0, n: n, total: total })
        .then(function () { return idbGet('legacy'); })
        .then(function (back) {
          if (!back || back.raw !== legacyRaw) { var e = Error('protected copy mismatch'); e.code = 'protect'; throw e; }
          st.protected = back.len;
          /* 4) دلوقتي بس: مسح المفتاح القديم */
          st.step = 'free';
          localStorage.removeItem(key);
          st.freed = true;
          /* 5) الأجزاء atoms على دفعات 4 */
          st.step = 'atom';
          var list = [];
          for (var c = 0; c < plan.firstPresent; c++) {
            var slice = plan.legacy.slice(c * plan.chunk, (c + 1) * plan.chunk);
            if (slice.length !== plan.expected[c]) { var e2 = Error('slice ' + c); e2.code = 'slice'; throw e2; }
            list.push([chunkName(key, c), slice]);
          }
          var p = Promise.resolve();
          for (var i = 0; i < list.length; i += 4) (function (batch) {
            p = p.then(function () {
              return persistAtomic(batch).then(function () { batch.forEach(function (e) { st.written.push(e[0]); }); });
            });
          })(list.slice(i, i + 4));
          return p;
        })
        .then(function () {
          /* 6) تحقق */
          st.step = 'verify';
          return readOverlay().then(function () {
            var p = Promise.resolve(), lens = {};
            for (var c = 0; c < n; c++) (function (c) {
              p = p.then(function () { return persisted(chunkName(key, c)).then(function (v) { lens[c] = Array.isArray(v) ? v.length : -1; }); });
            })(c);
            return p.then(function () {
              var sum = 0, bad = [];
              for (var c = 0; c < n; c++) { sum += (lens[c] > 0 ? lens[c] : 0); if (lens[c] !== plan.expected[c]) bad.push(c + '=' + lens[c] + '/' + plan.expected[c]); }
              st.usageAfter = localUsage();
              var probe = headroom(130 * 1024);
              if (bad.length || sum !== total) return { ok: false, code: 'verify', sum: sum, want: total, bad: bad, st: st };
              return { ok: true, code: 'ok', total: sum, want: total, st: st, probe: probe };
            });
          });
        })
        .catch(function (e) {
          var code = (e && e.code) || 'write';
          var out = { ok: false, code: code, err: errName(e), st: st };
          if (st.written.length) { try { atomDelete(st.written); } catch (e2) { } }
          /* أي فشل بعد مسح المفتاح: رجّعه من النسخة المحمية قبل أي حاجة تانية */
          if (st.freed) {
            try {
              if (legacyRaw != null) { localStorage.setItem(key, legacyRaw); st.restored = true; out.restored = true; }
            } catch (e3) { out.restoreErr = errName(e3); }
          }
          return out;
        });
    });
  }

  function undoRebuild() {
    return idbGet('legacy').then(function (rec) {
      if (!rec) return { ok: false, code: 'noundo' };
      var key = storageKey('products'), keys = [];
      for (var c = 0; c < (rec.n || 0); c++) keys.push(chunkName(key, c));
      return atomDelete(keys).then(function () {
        try {
          if (rec.raw != null) localStorage.setItem(key, rec.raw);
          return { ok: true, cleared: keys.length };
        } catch (e) { return { ok: false, code: 'restore', err: errName(e) }; }
      });
    }, function () { return { ok: false, code: 'noundo' }; });
  }

  /* ---------- 111: نقل الحقول المتقسّمة من localStorage لـIndexedDB ----------
     نسخ خام (نفس النص المشفّر زي ما هو) → تحقق بالقراءة إنه اتقرأ بنفس النص →
     بعد كده بس يمسح من localStorage. لو أي خطوة فشلت: كل جزء اتكتب بيتمسح،
     والـlocalStorage زي ما هو بالحرف. التشغيل التاني مش بيعمل حاجة. */
  function idbGetKey(db, k) {
    return new Promise(function (res, rej) {
      var t = db.transaction('data', 'readonly'), q = t.objectStore('data').get(k);
      q.onsuccess = function () { res(q.result === undefined ? null : q.result); };
      t.onerror = t.onabort = function () { rej(t.error || Error('read')); };
    });
  }
  function idbPutKey(db, k, v) {
    return new Promise(function (res, rej) {
      var t = db.transaction('data', 'readwrite');
      t.objectStore('data').put(v, k);
      t.oncomplete = function () { res(true); };
      t.onerror = t.onabort = function () { rej(t.error || Error('write')); };
    });
  }
  function idbDelKey(db, k) {
    return new Promise(function (res) {
      try { var t = db.transaction('data', 'readwrite'); t.objectStore('data').delete(k); t.oncomplete = function () { res(true); }; t.onerror = function () { res(false); }; }
      catch (e) { res(false); }
    });
  }
  function migrateToAtoms() {
    var done = false;
    try { done = localStorage.getItem('pos.storage.atoms') === 'v1'; } catch (e) { }
    if (done) return Promise.resolve({ skipped: true });
    var bases = [];
    chunks.forEach(function (f) { bases.push(K[f]); });
    var keys = [];
    try {
      for (var i = 0; i < localStorage.length; i++) {
        var k = localStorage.key(i);
        if (!k) continue;
        for (var b = 0; b < bases.length; b++) {
          var base = bases[b];
          if (k === base || k === base + '.meta' || k.indexOf(base + '.') === 0) { keys.push(k); break; }
        }
      }
    } catch (e) { }
    if (!keys.length) return Promise.resolve({ moved: 0 });   /* مفيش حاجة تتنقل — منحطّش العلامة */
    var created = [], moved = 0, db = null;
    return openBookDB().then(function (d) {
      db = d;
      var p = Promise.resolve();
      keys.forEach(function (k) {
        p = p.then(function () {
          var raw;
          try { raw = localStorage.getItem(k); } catch (e) { return; }
          if (raw == null) return;
          return idbGetKey(db, k).then(function (cur) {
            if (cur != null) return;                 /* الجزء موجود بالفعل — منلمسوش */
            return idbPutKey(db, k, raw).then(function () { created.push(k); moved++; });
          });
        });
      });
      return p;
    }).then(function () {
      var q = Promise.resolve();
      created.forEach(function (k) {
        q = q.then(function () {
          var raw;
          try { raw = localStorage.getItem(k); } catch (e) { return; }
          return idbGetKey(db, k).then(function (back) {
            if (back !== raw) { var e = Error('verify'); e.code = 'verify'; throw e; }
          });
        });
      });
      return q;
    }).then(function () {
      created.forEach(function (k) { try { localStorage.removeItem(k); } catch (e) { } });
      try { localStorage.setItem('pos.storage.atoms', 'v1'); } catch (e) { }
      return { moved: moved };
    }, function (e) {
      var q = Promise.resolve();
      created.forEach(function (k) { q = q.then(function () { return idbDelKey(db, k); }); });
      return q.then(function () { return { ok: false, code: (e && e.code) || 'write', err: errName(e) }; });
    });
  }

  function loadBook() {
    return migrateToAtoms().then(function (m) {
      window.__mig = m;
      return loadBookInner();
    });
  }
  function loadBookInner() {
    window.__mk('load-start');
    if(!dataKey()) {noteBroken('key');return Promise.resolve(false);}
    var staged=Object.create(null);
    function readField(field){
      var key=storageKey(field);
      function base(){return persisted(key).then(function(v){staged[field]=v===undefined?bookDefault(field):v;});}
      if(!chunks.has(field))return base();
      return persisted(key+'.meta').then(function(meta){
        if(!meta)return base();
        if(!Number.isSafeInteger(meta.n)||meta.n<0||meta.n>20000||!Number.isSafeInteger(meta.len)||meta.len<0){noteBroken(key);return;}
        var parts=[];
        for(var i=0;i<meta.n;i++)parts.push(persisted(chunkName(key,i)));
        return Promise.all(parts).then(function(list){
          var out=[];
          for(var j=0;j<list.length;j++){
            var part=list[j];
            if(!Array.isArray(part)){noteBroken(chunkName(key,j));return;}
            for(var q=0;q<part.length;q++)out.push(part[q]);
          }
          if(out.length!==meta.len&&meta.len)noteBroken(key);
          staged[field]=out;
        });
      });
    }
    /* كل الحقول والأجزاء بتتقرا مع بعض بدل واحد ورا التاني.
       كل قراءة رحلة كاملة للـworker، والرحلة هي التكلفة مش فك التشفير. */
    return readOverlay().then(function(){
      return Promise.all(savedFields.map(readField));
    }).then(function(){
      window.__mk('fields-read');
      if(STORE_PROBLEM)return false;
      savedFields.forEach(function(k){var v=staged[k];if(chunks.has(k)||Array.isArray(bookDefault(k))){if(!Array.isArray(v)){noteBroken(storageKey(k));return;}} S[k]=v;});
      if(STORE_PROBLEM)return false;
      return hydrateArchives().catch(function(e){RECOVER_WARN='arch:'+String((e&&e.message)||e);}).then(function(){ if(STORE_PROBLEM)return false; return recoverOrphanArchives().catch(function(e){RECOVER_WARN='orphan:'+String((e&&e.message)||e);}); }).then(function(){ if(STORE_PROBLEM)return false;
      return recoverFromChunks().then(function(){ if(STORE_PROBLEM)return false;
      var d=defaultSettings();S.settings=Object.assign(d,S.settings||{});
      try{var _t=todayISO();if(S.settings.periodStart&&S.settings.periodStart>_t){S.settings.periodStart=_t;PERIOD_FIXED=1;}}catch(e){}
      return persisted(BK_PASS_KEY).then(function(existing){
        if(STORE_PROBLEM)return false;
        READY=true;
        window.__mk('ready');
        if(typeof existing==='string')backupPass=existing;
        var old=String(S.settings.bkPass||'');
        if(old && (backupPass || setBkPass(old))){delete S.settings.bkPass; save(['settings']);}
        if(PERIOD_FIXED)save(['settings']);
        return persisted('pos.sync.base2').then(function(meta){if(meta&&typeof meta==='object')syncMeta=meta;applyLook();if(STORE_PROBLEM)READY=false;return READY;});
      });
      });
      });
    });
  }
  function num(v) { var n = Number(v); return isNaN(n) ? 0 : n; }
  function money(n) { var v = Math.round(num(n) * 100) / 100; return v.toLocaleString('en-US', { maximumFractionDigits: 2 }); }

  var S = { ui:{route:'pos',q:'',tab:'sell',range:'today',draft:null,cart:[],filter:''} };
  savedFields.forEach(function(k){S[k]=bookDefault(k);});

  function defaultSettings() {
    return {
      shopName: 'سوفت دريمز ستور', phone: '01096848179', address: 'القضاة - كفر سقر', currency: 'ج.م',
      invoicePaper: 'a4',
      invFont: 'cairo', invScale: 1, invHead: '#1D4FD8', invAccent: '#1D4FD8',        // a4 | 80 | 58  (thermal roll)
      labelPaper: '58x40',       // thermal label 58x40 | 40x30
      labelCopies: 1,
      barcodePrefix: '20',
      taxPct: 0,
      printers: [],
      defInvoice: '',
      defLabel: '',
      theme: 'navy',
      font: 'cairo',
      taxNo: '',
      footer: 'شكرًا لتعاملكم معنا • للاستفسار: ',
      quoteDays: 7,
      closeDate: '12-31',
      workDays: 26,
      periodStart: '',
      requireShift: false,
      requireAppLock: false,
      managerGate: false,
      roleDefault: 'cashier',
      invoiceCopies: 2,
      /* 119: اللي بيطلع في الفاتورة — الافتراضي هو اللي بيطلع النهاردة */
      invShowCustName: 1, invShowCustPhone: 1, invShowPrevBal: 1, invShowItemNo: 1,
      invShowExpiry: 0, invShowDesc: 0, invShowImage: 0,
      invCut: 1, invDrawer: 0, invMarginMm: 10,
      monthTarget: 0,
      sttUrl: '',
      sttToken: '',
      bkPass: '',
      bkMigrated: 0,
      payMethods: [
        { id: 'cash', name: 'نقدي', wallet: '', on: true },
        { id: 'vcash', name: 'فودافون كاش', wallet: '', on: true },
        { id: 'instapay', name: 'إنستا باي', wallet: '', on: true },
        { id: 'card', name: 'بطاقة', wallet: '', on: true },
        { id: 'bank', name: 'تحويل بنكي', wallet: '', on: true },
        { id: 'credit', name: 'آجل (على الحساب)', wallet: '', on: true }
      ],
      logo: ''
    };
  }
  if (!S.settings) S.settings = defaultSettings();
  else { var d = defaultSettings(); Object.keys(d).forEach(function (k) { if (S.settings[k] === undefined) S.settings[k] = d[k]; }); }

  function applyLook() {
    var h = document.documentElement;
    if (S.settings.theme && S.settings.theme !== 'navy') h.setAttribute('data-theme', S.settings.theme);
    else h.removeAttribute('data-theme');
    h.setAttribute('data-font', S.settings.font || 'cairo');
  }
  applyLook();
  /* Big collections are stored in fixed chunks and written from the tail, so a
     sale appends a few kilobytes instead of rewriting the whole book. */
  var CHUNK=500, productDirty=false, productMap=null;
  function chunkName(key,i){return key+'.'+i;}
  function touchProducts(){productDirty=true;productMap=null;bump();}
  /* 111: الحقول المتقسّمة بتتكتب atoms في IndexedDB، مش في localStorage.
     localStorage بقى للحقول الصغيرة بس، فسقفه مش سقف التطبيق. */
  var chunkWrites=0, chunkWriteErr='';
  function chunkWrite(entries){
    chunkWrites++;
    persistAtomic(entries).then(function(){chunkWrites--;},function(e){
      chunkWrites--;chunkWriteErr=errName(e);SAVE_FAILED++;
      toast('الحفظ ما كملش ('+(e&&e.name||'error')+'). البيانات اللي على الجهاز زي ما هي.');
    });
    return true;
  }
  /* 122: بناء كتاب من الأجزاء اللي الـmeta بتاعها بقى صفر — ده اللي بيسيب
     سنة كاملة مدفونة بعد إقفال فاشل على 120. بنقرا الأجزاء نفسها، مش الـmeta. */
  function strayChunks(key){
    var found=[];
    try{
      var re=new RegExp('^'+String(key).replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'\.(\\d+)$');
      Object.keys(overlay).forEach(function(k){var m=re.exec(k);if(m)found.push([Number(m[1]),k]);});
    }catch(e){return Promise.resolve([]);}
    if(!found.length)return Promise.resolve([]);
    found.sort(function(a,b){return a[0]-b[0];});
    return Promise.all(found.map(function(x){return persisted(x[1]);})).then(function(list){
      var out=[];
      list.forEach(function(p){if(Array.isArray(p))out=out.concat(p);});
      return out;
    });
  }
  function saveChunked(key,arr) {
    var n=Math.ceil(arr.length/CHUNK), entries=[];
    for(var i=0;i<n;i++) entries.push([chunkName(key,i),arr.slice(i*CHUNK,(i+1)*CHUNK)]);
    entries.push([key+'.meta',{n:n,len:arr.length}]);
    /* 122: الأجزاء اللي بقت برّه الرقم الجديد بتتفضّى في نفس المعاملة،
       عشان مفيش صفوف قديمة تفضل مستخبية ورا meta بيقول صفر */
    var prev=overlay[key+'.meta'], pn=(prev&&Number(prev.n))||0;
    for(var j=n;j<pn;j++) entries.push([chunkName(key,j),[]]);
    return chunkWrite(entries);
  }
  /* only the chunks a change actually touched go to disk, never the whole catalogue */
  function productChunkEntries(next, prev) {
    prev = prev || S.products || [];
    var out = [], n = Math.ceil(next.length / CHUNK), pn = Math.ceil(prev.length / CHUNK);
    for (var i = 0; i < n; i++) {
      var b = next.slice(i * CHUNK, (i + 1) * CHUNK);
      if (i >= pn) { out.push([chunkName(K.products, i), b]); continue; }
      var a = prev.slice(i * CHUNK, (i + 1) * CHUNK), same = a.length === b.length;
      if (same) { for (var j = 0; j < a.length; j++) { if (a[j] !== b[j]) { same = false; break; } } }
      if (!same) out.push([chunkName(K.products, i), b]);
    }
    out.push([K.products + '.meta', { n: n, len: next.length }]);
    return out;
  }
  function save(fields) {
    if(!READY || STORE_PROBLEM || transactionBusy)return false;
    SAVE_FAILED=0;
    var list=Array.isArray(fields)?fields:savedFields.filter(function(k){return k!=='products'||productDirty;});
    if(list.includes('ledger')||list.includes('products')||list.includes('sales')) bump();
    for(var i=0;i<list.length;i++) {
      var field=list[i], key=storageKey(field);
      var ok;
      if(field==='archives'){ if(archDirty){ archDirty=false; ok=chunkWrite(archiveEntries()); } else ok=true; }
      else ok=chunks.has(field)?saveChunked(key,S[field]):jset(key,S[field]);
      if(!ok)return false;
      if(field==='products'){
        productDirty=false;
        try{ if(localStorage.getItem(key+'.meta')&&localStorage.getItem(key))localStorage.removeItem(key); }catch(e){}
      }
    }
    S._seqPrev=null;return true;
  }

  /* ---------- dates ---------- */
  /* 131: التاريخ لازم يكون يوم حقيقي في التقويم، مش شكل تاريخ بس */
  function isRealDate(v){
    var s2=String(v||'').slice(0,10);
    if(!/^\d{4}-\d{2}-\d{2}$/.test(s2))return false;
    var y=Number(s2.slice(0,4)),m=Number(s2.slice(5,7)),d=Number(s2.slice(8,10));
    if(!(m>=1&&m<=12)||!(d>=1&&d<=31))return false;
    var dt=new Date(y,m-1,d);
    return dt.getFullYear()===y&&dt.getMonth()===m-1&&dt.getDate()===d;
  }
  function todayISO(d) { var x = d ? new Date(d) : new Date(); return x.getFullYear() + '-' + pad(x.getMonth() + 1) + '-' + pad(x.getDate()); }
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function fmtDate(iso) { if (!iso) return ''; var p = String(iso).slice(0, 10).split('-'); return p[2] + '/' + p[1] + '/' + p[0]; }
  function fmtTime(ts) { var d = new Date(num(ts)); if(!ts||isNaN(d.getTime())) return ''; return pad(d.getHours()) + ':' + pad(d.getMinutes()); }
  function inRange(iso, range) {
    var t = todayISO(), d = new Date(); d.setHours(0, 0, 0, 0);
    if (range === 'today') return iso === t;
    if (range === 'week') { var w = new Date(d); w.setDate(w.getDate() - 6); return iso >= todayISO(w); }
    if (range === 'month') { var m = new Date(d); m.setDate(m.getDate() - 29); return iso >= todayISO(m); }
    return true;
  }

  /* ---------- users and permissions ---------- */
  /* the app never trusts the screen: every guarded action asks can() before it runs */
  var ALL_ACTIONS = ['sell', 'return', 'shift', 'voucherIn', 'voucherOut', 'viewStock', 'viewInvoices', 'viewCustomers',
    'viewQuotes', 'print', 'creditCollect', 'editPrice', 'editProduct', 'deleteProduct', 'deleteInvoice', 'seeProfit',
    'seeCost', 'buy', 'expenses', 'reports', 'settings', 'printers', 'yearClose', 'import', 'backups', 'users',
    'voidDoc', 'payroll', 'branch', 'damage', 'count'];
  var ACTION_LABELS = {
    sell: 'بيع', return: 'مرتجعات', shift: 'وردية ودرج', voucherIn: 'مقبوضات', voucherOut: 'سند صرف',
    viewStock: 'شوف المخزون', viewInvoices: 'شوف الفواتير', viewCustomers: 'العملاء', viewQuotes: 'عروض الأسعار',
    print: 'طباعة', creditCollect: 'تحصيل آجل', editPrice: 'تعديل الأسعار', editProduct: 'تعديل الأصناف',
    deleteProduct: 'حذف صنف', deleteInvoice: 'حذف فاتورة', seeProfit: 'شوف الأرباح', seeCost: 'شوف التكلفة',
    buy: 'شراء بضاعة', expenses: 'مصاريف', reports: 'تقارير', settings: 'إعدادات', printers: 'طابعات',
    yearClose: 'إقفال سنوي', import: 'استيراد', backups: 'نسخ احتياطي', users: 'المستخدمين', voidDoc: 'إلغاء مستندات',
    payroll: 'رواتب', branch: 'فروع', damage: 'توالف', count: 'جرد'
  };
  var ROLE_ACTIONS = {
    cashier: ['sell', 'return', 'shift', 'voucherIn', 'viewStock', 'viewInvoices', 'viewCustomers', 'viewQuotes', 'print', 'creditCollect'],
    manager: ALL_ACTIONS.slice(),
    accountant: ['viewStock', 'viewInvoices', 'viewCustomers', 'viewQuotes', 'print', 'seeProfit', 'seeCost', 'reports',
      'expenses', 'buy', 'voucherIn', 'voucherOut', 'creditCollect', 'payroll', 'import', 'backups', 'count'],
    custom: []
  };
  var ROLE_LABELS = { manager: 'مدير', cashier: 'مبيعات', accountant: 'محاسب', custom: 'صلاحيات مخصصة' };
  var SESSION_DAYS = 30;
  function userById(id) {
    for (var i = 0; i < S.users.length; i++) if (S.users[i].id === id) return S.users[i];
    return null;
  }
  function userByName(n) {
    var q = String(n || '').trim().toLowerCase();
    for (var i = 0; i < S.users.length; i++) if (String(S.users[i].name || '').trim().toLowerCase() === q) return S.users[i];
    return null;
  }
  function sessionValid() {
    var s = S.session;
    if (!s || !s.role) return false;
    if (s.role === 'cashier') return true;
    if (s.role === 'user') { var u = userById(s.userId); return !!(u && u.active !== false); }
    /* جلسة المالك اللي فتحت برقم سري: محلية بالكامل، مفيش توكن سيرفر ومحتاجة نت أصلاً */
    if (s.role === 'manager' && s.local === true) return num(s.expiresAt) > Date.now();
    return s.role==='manager' && num(s.expiresAt)>Date.now() && !!(window.SDAuth&&SDAuth.isOwnerToken(s.idToken,false));
  }
  function role() {
    if (!S.settings || S.settings.managerGate !== true) return 'manager';
    if (!appUnlocked || !sessionValid()) return 'cashier';
    var s = S.session;
    if (s.role === 'user') { var u = userById(s.userId); return u && u.role!=='manager' ? u.role : 'cashier'; }
    return s.role;
  }
  function currentUser() {
    if (!appUnlocked || !sessionValid() || !S.session || S.session.role !== 'user') return null;
    return userById(S.session.userId);
  }
  function currentUserName() {
    var u = currentUser();
    if (u) return u.name;
    if (managerUnlocked()) return S.session.name || 'مدير';
    return '';
  }
  function isManager() { if (!S.settings || S.settings.managerGate !== true) return true; return role() === 'manager'; }
  function permsOf(user) {
    if (!user) return ROLE_ACTIONS.cashier.slice();
    if (user.role === 'manager') return ROLE_ACTIONS.cashier.slice();
    if (user.role === 'accountant') return ROLE_ACTIONS.accountant.slice();
    if (user.role === 'cashier') return ROLE_ACTIONS.cashier.slice();
    return Array.isArray(user.perms) ? user.perms.slice() : [];
  }
  function can(action) {
    /* صلاحيات المدير مقفولة افتراضيًا: صاحب المتجر شغال لوحده، فمفيش شاشة صلاحيات.
       لو اتفتحت من الإعدادات، بيرجع بالظبط لسلوك الصلاحيات القديم. */
    if (!S.settings || S.settings.managerGate !== true) return true;
    var u = currentUser();
    if (u) return permsOf(u).indexOf(action) >= 0;
    if (managerUnlocked()) return true;
    return (ROLE_ACTIONS.cashier || []).indexOf(action) >= 0;
  }
  function signInManager(name, email, tok) {
    if(!tok||!window.SDAuth||!SDAuth.isOwnerToken(tok.idToken,true))return null;
    S.session = {
      role: 'manager', name: name || 'مدير', email: email || '', since: Date.now(),
      expiresAt: Date.now() + SESSION_DAYS * 86400000,
      idToken: tok && tok.idToken || '', refreshToken: tok && tok.refreshToken || '',
      tokenUntil: Date.now() + ((tok && num(tok.expiresIn) || 0) * 1000)
    };
    if(!save(['session'])){S.session=null;return null;}unlockApp();
    return S.session;
  }
  function sessionToken() {
    if(!managerUnlocked())return '';
    var s = S.session;
    if(SDAuth.isOwnerToken(s.idToken,true)&&num(s.tokenUntil)>Date.now()+60000)return s.idToken;
    return '';
  }
  function setSessionToken(tok) {
    if(!managerUnlocked()||!tok||!SDAuth.isOwnerToken(tok.idToken,true))return;
    S.session.idToken = tok.idToken || '';
    if (tok.refreshToken) S.session.refreshToken = tok.refreshToken;
    S.session.tokenUntil = Date.now() + (num(tok.expiresIn) || 3600) * 1000;
    save(['session']);
  }
  function signOut(){lockApp();S.session=null;save(['session']);}
  function managerLeftDays() {
    if (!sessionValid() || role() !== 'manager') return 0;
    return Math.max(0, Math.ceil((num(S.session.expiresAt) - Date.now()) / 86400000));
  }

  /* ---------- رقم المالك السري: فتح البرنامج وصلاحيات المدير من غير نت ----------
     بيتخزن مشفّر (PBKDF2 مع ملح خاص) على الجهاز، مش نص. المحاولات الغلط بتتأخر
     وبتطول كل مرة. مسار الإيميل زي ما هو، وده مسار تاني جنبه مش بديل عنه. */
  var PIN_KEY='pos.owner.pin', PIN_GUARD='pos.owner.guard', PIN_MIN=4, PIN_MAX=8;
  function pinRec(){ try{ var v=JSON.parse(localStorage.getItem(PIN_KEY)||'null'); return v&&v.hash&&v.salt?v:null; }catch(e){ return null; } }
  function hasPin(){ return !!pinRec(); }
  function pinGuard(){ try{ var g=JSON.parse(localStorage.getItem(PIN_GUARD)||'null')||{}; return {n:num(g.n)||0,until:num(g.until)||0,step:num(g.step)||0}; }catch(e){ return {n:0,until:0,step:0}; } }
  function setPinGuard(g){ try{ localStorage.setItem(PIN_GUARD,JSON.stringify(g)); }catch(e){} }
  function pinWait(){ var g=pinGuard(); return Math.max(0, Math.ceil((g.until-Date.now())/60000)); }
  function pinFail(){
    var g=pinGuard(); g.n=(num(g.n)||0)+1;
    if(g.n>=5){ g.step=(num(g.step)||0)+1; var mins=[1,5,15,60][Math.min(g.step-1,3)]; g.until=Date.now()+mins*60000; g.n=0; }
    setPinGuard(g); return {left:5-g.n, wait:pinWait()};
  }
  function pinReset(){ setPinGuard({n:0,until:0,step:0}); }
  function pinDigits(v){ return String(v==null?'':v).replace(/[^0-9]/g,''); }
  function setOwnerPin(pin){
    var d=pinDigits(pin);
    if(d.length<PIN_MIN||d.length>PIN_MAX)return Promise.resolve({ok:false,code:'len'});
    var salt=randHex(16);
    return hashPassword(d,salt).then(function(h){
      try{ localStorage.setItem(PIN_KEY,JSON.stringify({v:1,salt:salt,hash:h,len:d.length,at:Date.now()})); }
      catch(e){ return {ok:false,code:'store'}; }
      pinReset(); return {ok:true};
    });
  }
  function checkOwnerPin(pin){
    var r=pinRec(); if(!r)return Promise.resolve({ok:false,code:'nopin'});
    var w=pinWait(); if(w>0)return Promise.resolve({ok:false,code:'locked',minutes:w});
    return hashPassword(pinDigits(pin),r.salt).then(function(h){
      if(h!==r.hash){ var f=pinFail(); return {ok:false,code:'wrong',left:f.left,wait:f.wait}; }
      pinReset(); return {ok:true};
    });
  }
  function clearOwnerPin(){
    try{ localStorage.removeItem(PIN_KEY); }catch(e){}
    pinReset();
    if(S.session&&S.session.local){ S.session=null; save(['session']); lockApp(); }
    return true;
  }
  function unlockWithPin(pin){
    return checkOwnerPin(pin).then(function(res){
      if(!res.ok)return res;
      S.session={role:'manager',name:'المالك',email:'',local:true,since:Date.now(),expiresAt:Date.now()+3650*86400000,idToken:'',refreshToken:'',tokenUntil:0};
      if(!save(['session'])){S.session=null;return {ok:false,code:'store'};}
      unlockApp();
      return {ok:true};
    });
  }
  function randHex(n) {
    var a = new Uint8Array(n), out = '';
    if (window.crypto && window.crypto.getRandomValues) window.crypto.getRandomValues(a);
    else for (var i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256);
    for (var j = 0; j < a.length; j++) out += ('0' + a[j].toString(16)).slice(-2);
    return out;
  }
  function hashPassword(pass, salt) {
    var enc = new TextEncoder();
    if (window.crypto && window.crypto.subtle && window.crypto.subtle.importKey) {
      return window.crypto.subtle.importKey('raw', enc.encode(String(pass)), { name: 'PBKDF2' }, false, ['deriveBits'])
        .then(function (key) {
          return window.crypto.subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode(salt), iterations: 150000, hash: 'SHA-256' }, key, 256);
        })
        .then(function (bits) {
          var b = new Uint8Array(bits), out = '';
          for (var i = 0; i < b.length; i++) out += ('0' + b[i].toString(16)).slice(-2);
          return out;
        });
    }
    /* fallback for very old webviews: still salted and iterated, just weaker */
    var h = 0x811c9dc5;
    var str = salt + '|' + String(pass) + '|' + salt;
    for (var k = 0; k < 20000; k++) {
      for (var i2 = 0; i2 < str.length; i2++) { h ^= str.charCodeAt(i2); h = (h * 16777619) >>> 0; }
    }
    return Promise.resolve('fb' + h.toString(16));
  }
  function createUser(o) {
    var name = String(o.name || '').trim();
    if (!name) return Promise.reject(new Error('name'));
    if (userByName(name)) return Promise.reject(new Error('exists'));
    if (String(o.password || '').length < 4) return Promise.reject(new Error('short'));
    var salt = randHex(16);
    return hashPassword(o.password, salt).then(function (hash) {
      var u = {
        id: 'u' + uid(9), name: name, role: ['cashier','accountant','custom'].includes(o.role)?o.role:'cashier',
        perms: Array.isArray(o.perms) ? o.perms : [], salt: salt, pass: hash,
        active: true, createdAt: Date.now(), createdBy: currentUserName()
      };
      S.users.push(u);
      save();
      return u;
    });
  }
  function setUserPassword(id, password) {
    var u = userById(id);
    if (!u) return Promise.reject(new Error('missing'));
    if (String(password || '').length < 4) return Promise.reject(new Error('short'));
    var salt = randHex(16);
    return hashPassword(password, salt).then(function (hash) {
      u.salt = salt; u.pass = hash; u.updatedAt = Date.now();
      save();
      return u;
    });
  }
  function verifyUser(name, password) {
    var u = userByName(name);
    if (!u || u.active === false) return Promise.resolve(null);
    return hashPassword(password, u.salt).then(function (hash) {
      return hash === u.pass ? u : null;
    });
  }
  function signInUser(u) {
    if (!u) return null;
    S.session = { role: 'user', userId: u.id, name: u.name, since: Date.now() };
    if(!save(['session'])){S.session=null;return null;}unlockApp();
    return S.session;
  }
  function setUser(id, patch) {
    var u = userById(id);
    if (!u) return null;
    Object.keys(patch || {}).forEach(function (k) { u[k] = patch[k]; });
    u.updatedAt = Date.now();
    save();
    return u;
  }
  function deleteUser(id) {
    S.users = S.users.filter(function (u) { return u.id !== id; });
    if (S.session && S.session.userId === id) S.session = null;
    save();
  }
  function guard(action) {
    if (can(action)) return true;
    toast('الإجراء ده للمدير بس');
    return false;
  }

  /* ---------- payment methods ---------- */
  /* cash is the only money that reaches the drawer; every other method is collected
     electronically and is reconciled on its own line, never mixed into cash. */
  function payMethods() {
    if (!Array.isArray(S.settings.payMethods) || !S.settings.payMethods.length) S.settings.payMethods = defaultSettings().payMethods;
    return S.settings.payMethods;
  }
  function payMethod(id) {
    var list = payMethods();
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return { id: id || 'cash', name: id === 'credit' ? 'آجل' : 'نقدي', wallet: '', on: true };
  }
  /* الأسماء المعتمدة لطرق السداد الأربعة — العرض بس، والمعرّفات زي ما هي */
  var PAY_CANON = { cash: 'نقدي', vcash: 'محفظة إلكترونية', instapay: 'إنستاباي', bank: 'حساب بنكي' };
  function payName(id) { return PAY_CANON[id] || payMethod(id).name; }
  function isCredit(id) { return id === 'credit'; }
  function payOn() { return payMethods().filter(function (m) { return m.on !== false; }); }
  function salePaid(s) {
    if (s && s.paid != null) return num(s.paid);
    return s && isCredit(s.payment) ? 0 : num(s && s.total);
  }
  function saleCredit(s) { return Math.round((num(s && s.total) - salePaid(s)) * 100) / 100; }
  /* المرتجعات على فاتورة معينة: إجماليها والجزء اللي كان على الحساب.
     ده للعرض والطباعة بس. القيد المحاسبي وتوزيع المرتجع بيستخدموا saleCredit الخام. */
  function saleReturns(sale) {
    var out = { total: 0, credit: 0 };
    if (!sale || !sale.id) return out;
    var raw = num(sale.total) - salePaid(sale), ratio = num(sale.total) ? raw / num(sale.total) : 0;
    (S.returns || []).forEach(function (r) {
      if (r.voided || r.saleId !== sale.id) return;
      out.total += num(r.total);
      out.credit += (r.credit != null ? num(r.credit) : Math.round(num(r.total) * ratio * 100) / 100);
    });
    out.total = Math.round(out.total * 100) / 100;
    out.credit = Math.round(out.credit * 100) / 100;
    return out;
  }
  /* صافي آجل الفاتورة بعد مرتجعها — ده اللي الباقي على العميل منها */
  function saleCreditNet(s) { return Math.round((saleCredit(s) - saleReturns(s).credit) * 100) / 100; }
  function linePaid(e) { if (e.paidAmt != null) return num(e.paidAmt); return isCredit(e.payment) ? 0 : num(e.amount); }
  function lineCredit(e) { if (e.creditAmt != null) return num(e.creditAmt); return isCredit(e.payment) ? num(e.amount) : 0; }
  function payBucketAdd(by, e) {
    var p = linePaid(e), c = lineCredit(e);
    if (p) { var id = e.payment && !isCredit(e.payment) ? e.payment : 'cash'; by[id] = Math.round(((by[id] || 0) + p) * 100) / 100; }
    if (c) by.credit = Math.round(((by.credit || 0) + c) * 100) / 100;
  }
  function payTotals(by) {
    var cash = 0, credit = 0, electronic = 0;
    Object.keys(by).forEach(function (k) {
      var p = pi(by[k]);
      if (k === 'cash') cash += p;
      else if (k === 'credit') credit += p;
      else electronic += p;
    });
    return { by: by, cash: fromPi(cash), credit: fromPi(credit), electronic: fromPi(electronic), collected: fromPi(cash + electronic) };
  }

  /* ---------- products ---------- */
  var textMemo=new WeakMap();
  function textOf(p){var c=textMemo.get(p);if(!c||c.name!==p.name||c.model!==p.model||c.barcode!==p.barcode){c={name:p.name,model:p.model,barcode:p.barcode,text:(p.name+' '+(p.barcode||'')+' '+(p.model||'')).toLowerCase(),norm:arNorm(p.name)};textMemo.set(p,c);}return c;}

  /* منتج ليه حركة (بيع/مرتجع/حركة مخزن) مايتشالش من البيانات أبدًا، بيتخبى بس */
  function productHasHistory(id) {
    var i, j, s = S.sales || [], l = S.ledger || [];
    for (i = 0; i < s.length; i++) { var ls = s[i].lines || []; for (j = 0; j < ls.length; j++) if (ls[j] && ls[j].productId === id) return true; }
    for (i = 0; i < l.length; i++) if (l[i] && l[i].productId === id) return true;
    return false;
  }
  function hideProducts(ids) {
    var hid = 0, del = 0, keep = [];
    (S.products || []).forEach(function (p) {
      if (ids.indexOf(p.id) < 0) { keep.push(p); return; }
      if (productHasHistory(p.id)) { p.hidden = true; hid++; keep.push(p); }
      else del++;
    });
    S.products = keep; productMap = null; touchProducts();
    if (!save(['products'])) return { ok: false };
    return { ok: true, hidden: hid, deleted: del };
  }

  function searchProducts(query,limit){var out=[];for(var i=0;i<S.products.length && out.length<limit;i++){var p=S.products[i];if(p.hidden)continue;if(!query||textOf(p).text.indexOf(query)>=0)out.push(p);}return out;}
  function productById(id) { if(!productMap){productMap=Object.create(null);S.products.forEach(function(p){productMap[p.id]=p;});} return productMap[id]||null; }
  /* a scanner hands back 13 digits with a check digit, while his catalogue holds
     the same barcode as 12 — so both spellings of the same code have to find it */
  function eanCheck(twelve) {
    var sum = 0;
    for (var i = 0; i < 12; i++) { var d = Number(twelve.charAt(i)) || 0; sum += (i % 2 === 0) ? d : d * 3; }
    return String((10 - (sum % 10)) % 10);
  }
  function codeVariants(c) {
    var out = [c];
    var add = function (x) { if (x && out.indexOf(x) < 0) out.push(x); };
    if (/^\d{12}$/.test(c)) add(c + eanCheck(c));
    if (/^\d{13}$/.test(c)) { add(c.slice(0, 12)); if (c.charAt(0) === '0') add(c.slice(1)); }
    if (/^\d{13}$/.test(c) && c.charAt(0) === '0') { var t = c.slice(1); add(t); if (/^\d{12}$/.test(t)) add(t + eanCheck(t)); }
    var bare = c.replace(/^0+/, '');
    if (bare && bare !== c) add(bare);
    return out;
  }
  /* ---------- Arabic text matching ----------
     Speech and typing both mangle names: letters get swapped, spaces disappear,
     and the same word is written three ways. This normalises both sides and scores
     by character pairs, so a near miss still lands on the right product. */
  function arNorm(t) {
    var s2 = String(t == null ? '' : t).toLowerCase();
    s2 = s2.replace(/[\u064B-\u065F\u0670\u06D6-\u06ED\u0640]/g, '');   /* تشكيل وتطويل */
    s2 = s2.replace(/[أإآٱ]/g, 'ا').replace(/ى/g, 'ي').replace(/ؤ/g, 'و').replace(/ئ/g, 'ي').replace(/ة/g, 'ه');
    s2 = s2.replace(/[٠-٩]/g, function (d) { return String(d.charCodeAt(0) - 0x0660); });
    s2 = s2.replace(/[^0-9a-z\u0621-\u064a\s]/g, ' ');
    return s2.replace(/\s+/g, ' ').trim();
  }
  function bigrams(t) {
    var out = {}, i;
    var w = arNorm(t).replace(/ /g, '');
    for (i = 0; i < w.length - 1; i++) { var g = w.substr(i, 2); out[g] = (out[g] || 0) + 1; }
    return out;
  }
  function dice(a, b) {
    var A = bigrams(a), B = bigrams(b);
    var ka = Object.keys(A), kb = Object.keys(B);
    if (!ka.length || !kb.length) return 0;
    var inter = 0, total = 0, i;
    for (i = 0; i < ka.length; i++) { total += A[ka[i]]; if (B[ka[i]]) inter += Math.min(A[ka[i]], B[ka[i]]); }
    for (i = 0; i < kb.length; i++) total += B[kb[i]];
    return total ? (2 * inter) / total : 0;
  }
  /* closest products to a spoken or mistyped phrase */
  var BG_CACHE = Object.create(null), bgSize=0;   /* bigrams per name: 8,305 names get rebuilt on every keystroke otherwise */
  function bgCached(name) {
    var b = BG_CACHE[name];
    if (!b) {
      if (bgSize >= 12000) {BG_CACHE=Object.create(null);bgSize=0;}
      b = bigrams(name);
      BG_CACHE[name] = b; bgSize++;
    }
    return b;
  }
  function diceBG(A, B) {
    var ka = Object.keys(A), kb = Object.keys(B);
    if (!ka.length || !kb.length) return 0;
    var inter = 0, total = 0, i;
    for (i = 0; i < ka.length; i++) { total += A[ka[i]]; if (B[ka[i]]) inter += Math.min(A[ka[i]], B[ka[i]]); }
    for (i = 0; i < kb.length; i++) total += B[kb[i]];
    return total ? (2 * inter) / total : 0;
  }
  function fuzzyProducts(text, limit) {
    var q = arNorm(text);
    if (!q) return [];
    var qw = q.split(' ').filter(Boolean);
    var qb = bigrams(q);
    var out = [];
    for (var i = 0; i < S.products.length; i++) {
      var p = S.products[i];
      var name = textOf(p).norm;
      if (!name) continue;
      var score = diceBG(qb, bgCached(name));
      if (qw.length) {
        var hit = 0;
        for (var j = 0; j < qw.length; j++) if (name.indexOf(qw[j]) >= 0) hit++;
        score = score * 0.75 + (hit / qw.length) * 0.25;
        /* كل كلمة قلتها موجودة في الاسم: ده أقرب من مجرد تشابه حروف */
        if (hit === qw.length) score = Math.max(score, 0.55);
        /* الاسم نفسه بيبدأ بالكلام */
        if (name.indexOf(q) === 0) score = Math.max(score, 0.9);
      }
      var bc = String(p.barcode || '');
      if (bc && bc.indexOf(String(text).trim()) >= 0) score = 1;
      if (score >= 0.30) out.push({ p: p, score: score });
    }
    out.sort(function (a, b) { return b.score - a.score; });
    return out.slice(0, limit || 5);
  }

  /* ---------- 2027: فاتورة بالكلام ----------
     الكلام بيتحول لنص من خدمة/الغلاف، والنص هنا بيتفك على الجهاز:
     كمية + صنف + عميل + طريقة دفع. مفيش أي حاجة بتطلع بره. */
  var SD_AR_D = { '٠': 0, '١': 1, '٢': 2, '٣': 3, '٤': 4, '٥': 5, '٦': 6, '٧': 7, '٨': 8, '٩': 9 };
  var SD_QW = { 'واحد': 1, 'واحده': 1, 'اتنين': 2, 'إتنين': 2, 'تلاته': 3, 'ثلاثه': 3, 'اربعه': 4, 'أربعه': 4,
    'خمسه': 5, 'سته': 6, 'سبعه': 7, 'تمانيه': 8, 'ثمانيه': 8, 'تسعه': 9, 'عشره': 10 };
  var SD_PW = [['فودافون', 'vcash'], ['انستا', 'instapay'], ['إنستا', 'instapay'], ['فيزا', 'card'],
    ['كارت', 'card'], ['بطاقه', 'card'], ['تحويل', 'bank'], ['آجل', 'credit'], ['اجل', 'credit'],
    ['على الحساب', 'credit'], ['كاش', 'cash'], ['نقدي', 'cash']];
  function sdNorm(t) {
    return String(t || '')
      .replace(/[\u064B-\u0652\u0640]/g, '')
      .replace(/[أإآ]/g, 'ا').replace(/ى/g, 'ي').replace(/ة/g, 'ه')
      .replace(/[٠-٩]/g, function (d) { return SD_AR_D[d]; })
      .replace(/[،,.;]/g, ' ')
      .replace(/\s+/g, ' ').trim();
  }
  function parseSaleSpeech(text) {
    var raw = String(text || '').trim();
    var out = { raw: raw, qty: 1, qtyHeard: '', phrase: '', items: [], item: null,
      customer: null, custHit: '', customers: [], payment: null, paymentName: '', total: 0 };
    var t = sdNorm(raw);
    if (!t) return out;
    /* الكمية: رقم أو كلمة */
    var m = t.match(/(?:^|\s)(\d+(?:\.\d+)?)(?=\s|$)/);
    if (m) { out.qty = num(m[1]); out.qtyHeard = m[1]; t = t.replace(m[0], ' '); }
    else {
      for (var w in SD_QW) {
        var re = new RegExp('(?:^|\\s)' + w + '(?=\\s|$)');
        if (re.test(t)) { out.qty = SD_QW[w]; out.qtyHeard = w; t = t.replace(re, ' '); break; }
      }
    }
    /* طريقة الدفع */
    for (var i = 0; i < SD_PW.length; i++) {
      if (t.indexOf(SD_PW[i][0]) >= 0) { out.payment = SD_PW[i][1]; t = t.split(SD_PW[i][0]).join(' '); break; }
    }
    if (out.payment) out.paymentName = payMethod(out.payment).name;
    /* العميل: أطول كلمة في اسمه موجودة في الكلام، و«لمحمد» = «محمد» */
    var best = null, bestLen = 0, hit = '';
    (S.customers || []).forEach(function (c) {
      var n = sdNorm(c.name); if (!n) return;
      n.split(' ').forEach(function (word) {
        if (word.length < 3) return;
        if (new RegExp('(?:^|\\s)ل?' + word + '(?=\\s|$)').test(t) && word.length > bestLen) {
          best = c; bestLen = word.length; hit = word;
        }
      });
    });
    if (best) {
      out.customer = best; out.custHit = hit;
      out.customers = (S.customers || []).filter(function (c) {
        return c.id !== best.id && sdNorm(c.name).indexOf(hit) >= 0;
      }).slice(0, 2);
      t = t.replace(new RegExp('(?:^|\\s)ل?' + hit + '(?=\\s|$)'), ' ');
    }
    /* الصنف: الباقي من الكلام */
    var drop = { 'بيع': 1, 'بيعت': 1, 'اشتري': 1, 'اشتريت': 1, 'فاتوره': 1, 'فاتورة': 1,
      'صنف': 1, 'من': 1, 'و': 1, 'علي': 1, 'بـ': 1, 'ب': 1 };
    var phrase = t.split(' ').filter(function (x) { return x && !drop[x]; }).join(' ').trim();
    out.phrase = phrase;
    out.items = phrase ? fuzzyProducts(phrase, 3) : [];
    out.item = out.items.length ? out.items[0].p : null;
    if (out.item) out.total = Math.round(out.qty * priceFor(out.item, 'retail') * 100) / 100;
    return out;
  }

  function productByCode(code) {
    var c = String(code || '').trim();
    if (!c) return null;
    var want = codeVariants(c);
    for (var i = 0; i < S.products.length; i++) {
      var b = String(S.products[i].barcode || '').trim();
      if (b && want.indexOf(b) >= 0) return S.products[i];
    }
    return null;
  }
  /* ---------- one ledger: every document posts here once ---------- */
  /* Two caches keep the till fast at a big catalogue: stock per product is summed
     once instead of once per product, and the journal is built once per change
     instead of once per report. A version counter invalidates both. */
  var CACHE = { ver: 0, qty: null, qtyVer: -1, journal: null, journalVer: -1 };
  function bump() { CACHE.ver++; }
  function addLedger(e) {
    e.id = 'l' + uid(9);
    e.ts = e.ts || Date.now();
    S.ledger.push(e);
    bump();
    return e;
  }
  var sortMemo=new WeakMap();
  function byNewest(arr) {
    if(!arr)return [];
    var memo=sortMemo.get(arr);
    if(!memo||memo.n!==arr.length||memo.gen!==CACHE.ver){memo={n:arr.length,gen:CACHE.ver,rows:arr.slice().sort(function(a,b){return num(b.ts||0)-num(a.ts||0);})};sortMemo.set(arr,memo);}
    return memo.rows.slice();
  }
  function qtyIndex() {
    if (CACHE.qty && CACHE.qtyVer === CACHE.ver) return CACHE.qty;
    var map=Object.create(null);
    for (var i = 0; i < S.ledger.length; i++) {
      var e = S.ledger[i];
      if (!e.productId) continue;
      map[e.productId] = (map[e.productId] || 0) + num(e.qty);
    }
    CACHE.qty = map; CACHE.qtyVer = CACHE.ver;
    return map;
  }
  function qtyOf(p) {
    if (!p) return 0;
    var map = qtyIndex();
    var q = num(p.openQty) + num(map[p.id]);
    return Math.round(q * 1000) / 1000;
  }
  function removeDoc(ref) {
    S.ledger = S.ledger.filter(function (e) { return e.ref !== ref; });
  }
  /* حد التنبيه: لازم يكون متسجل للصنف نفسه وأكبر من صفر.
     صنف من غير حد متسجل (أو حده صفر) مبيتحسبش ناقص أبداً — مفيش حد عام بيتحسب مكانه. */
  function minLevel(p) {
    var m = p ? p.minQty : null;
    if (m === null || m === undefined || m === '') return 0;
    m = num(m);
    return m > 0 ? m : 0;
  }
  function isLow(p) { var lv = minLevel(p); return lv > 0 && qtyOf(p) <= lv; }
  function lowStock() { return S.products.filter(function (p) { return !p.hidden && isLow(p); }); }
  function stockValue() { var v = 0; S.products.forEach(function (p) { v += linePi(p.cost, qtyOf(p), 0); }); return fromPi(v); }

  /* ---------- images (IndexedDB, square crop, 320px thumb) ---------- */
  var idbP = null;
  function idbOpen() {
    if (idbP) return idbP;
    idbP = new Promise(function (res, rej) {
      if (!window.indexedDB) { rej(new Error('no idb')); return; }
      var rq = indexedDB.open('pos-media', 1);
      rq.onupgradeneeded = function () { if (!rq.result.objectStoreNames.contains('m')) rq.result.createObjectStore('m'); };
      rq.onsuccess = function () { res(rq.result); };
      rq.onerror = function () { rej(rq.error); };
    });
    return idbP;
  }
  function idbRun(mode, fn) {
    return idbOpen().then(function (db) {
      return new Promise(function (res, rej) {
        var t = db.transaction('m', mode), req = fn(t.objectStore('m'));
        t.oncomplete = function () { res(req ? req.result : undefined); };
        t.onerror = t.onabort = function () { rej(t.error || Error('transaction')); };
      });
    });
  }
  var IMG = Object.create(null), imgPending=Object.create(null), imgRenderTimer;
  function putImage(dataUrl, thumb) {
    var key = 'pi_' + uid(12);
    return idbRun('readwrite',function(st){try{var q=st.put(dataUrl,key);if(thumb)st.put(thumb,key+'_t');return q;}catch(e){st.transaction.abort();throw e;}}).then(function(){IMG[key]=dataUrl;if(thumb)IMG[key+'_t']=thumb;return key;});
  }
  function imgSrc(key) {
    if (!key) return null;
    if (IMG[key]) return IMG[key];
    if(imgPending[key])return null;
    imgPending[key]=true;
    idbRun('readonly',function(st){return st.get(key);}).then(function(v){if(!v)return;IMG[key]=v;clearTimeout(imgRenderTimer);imgRenderTimer=setTimeout(function(){var a=document.activeElement;if(window.UI && (!a||!(/^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName))))window.UI.render();},100);}).catch(function(){});
    return null;
  }
  function thumbSrc(key) {
    if (!key) return null;
    var t=IMG[key+'_t'];if(!t)imgSrc(key+'_t');return t||null;
  }
  function compressSquare(file, cb) {
    var reader = new FileReader();
    reader.onload = function () {
      var img = new Image();
      img.onload = function () {
        var side = Math.min(img.width, img.height);
        var sx = Math.round((img.width - side) / 2), sy = Math.round((img.height - side) / 2);
        var out = Math.min(900, side);
        var c = document.createElement('canvas'); c.width = out; c.height = out;
        var ctx = c.getContext('2d');
        ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, out, out);
        ctx.drawImage(img, sx, sy, side, side, 0, 0, out, out);
        var q = 0.74, url = c.toDataURL('image/jpeg', q);
        while (url.length > 150000 && q > 0.42) { q -= 0.08; url = c.toDataURL('image/jpeg', q); }
        var tc = document.createElement('canvas');
        var ts = Math.min(320, out); tc.width = ts; tc.height = ts;
        tc.getContext('2d').drawImage(c, 0, 0, ts, ts);
        cb(url, tc.toDataURL('image/jpeg', 0.7));
      };
      img.onerror = function () { toast('الصورة مش مقروءة'); };
      img.src = reader.result;
    };
    reader.onerror = function () { toast('مش قادر أقرا الصورة'); };
    reader.readAsDataURL(file);
  }

  /* ---------- barcode: EAN-13 ---------- */
  var L = ['0001101', '0011001', '0010011', '0111101', '0100011', '0110001', '0101111', '0111011', '0110111', '0001011'];
  var G = ['0100111', '0110011', '0011011', '0100001', '0011101', '0111001', '0000101', '0010001', '0001001', '0010111'];
  var R = ['1110010', '1100110', '1101100', '1000010', '1011100', '1001110', '1010000', '1000100', '1001000', '1110100'];
  var PAR = ['LLLLLL', 'LLGLGG', 'LLGGLG', 'LLGGGL', 'LGLLGG', 'LGGLLG', 'LGGGLL', 'LGLGLG', 'LGLGGL', 'LGGLGL'];

  function eanCheck(d12) {
    var s = 0;
    for (var i = 0; i < 12; i++) s += Number(d12.charAt(i)) * (i % 2 === 0 ? 1 : 3);
    return (10 - (s % 10)) % 10;
  }
  function eanComplete(code) {
    var c = String(code || '').replace(/\D/g, '');
    if (c.length === 13) return c;
    if (c.length === 12) return c + eanCheck(c);
    return null;
  }
  function eanBits(code13) {
    var first = code13.charAt(0), bits = '101';
    var par = PAR[Number(first)];
    for (var i = 1; i <= 6; i++) {
      var d = Number(code13.charAt(i));
      bits += (par.charAt(i - 1) === 'L' ? L[d] : G[d]);
    }
    bits += '01010';
    for (var j = 7; j <= 12; j++) bits += R[Number(code13.charAt(j))];
    bits += '101';
    return bits;
  }
  function drawBarcode(canvas, code, opts) {
    var c13 = eanComplete(code);
    if (!canvas) return false;
    opts = opts || {};
    var h = opts.height || 46, quiet = 9;
    if (!c13) {
      canvas.width = 240; canvas.height = 40;
      var g0 = canvas.getContext('2d');
      g0.fillStyle = '#fff'; g0.fillRect(0, 0, 240, 40);
      g0.fillStyle = '#000'; g0.font = 'bold 13px monospace'; g0.textAlign = 'center';
      g0.fillText(String(code || ''), 120, 24);
      return false;
    }
    var bits = eanBits(c13), unit = opts.unit || 2;
    var w = bits.length * unit + quiet * 2;
    canvas.width = w; canvas.height = h + 14;
    var ctx = canvas.getContext('2d');
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#000';
    for (var i = 0; i < bits.length; i++) if (bits.charAt(i) === '1') ctx.fillRect(quiet + i * unit, 0, unit, h);
    ctx.font = 'bold 11px monospace'; ctx.textAlign = 'center';
    ctx.fillText(c13, canvas.width / 2, h + 12);
    return true;
  }
  function newInternalCode() {
    var seq = String(S.seq.label++).padStart(5, '0');
    var body = String(S.settings.barcodePrefix || '20').slice(0, 4) + seq;
    while (body.length < 12) body = '0' + body;
    body = body.slice(0, 12);
    return body + eanCheck(body);
  }

  /* ---------- sales / purchases ---------- */
  function docNo(kind, n) {
    /* رقم فاتورة البيع رقم صريح من 1 — من غير بادئة سنة/شهر */
    if (kind === 'sale') return String(n);
    var d = new Date();
    var stamp = String(d.getFullYear()).slice(2) + pad(d.getMonth() + 1);
    return 'P' + stamp + '-' + String(n).padStart(4, '0');
  }
  function nextNo(kind) {
    if (!S._seqPrev) { try { S._seqPrev = JSON.stringify(S.seq); } catch (e) { } }
    var n = S.seq[kind] || 1;
    S.seq[kind] = n + 1;
    return docNo(kind, n);
  }
  /* الرقم اللي هيظهر كافتراضي، من غير ما نستهلكه */
  function peekNo(kind) { return docNo(kind, S.seq[kind] || 1); }
  /* أرقام عربية-هندية ومسافات بتتوحّد قبل المقارنة */
  function normalizeNo(v) {
    return String(v == null ? '' : v)
      .replace(/[\u0660-\u0669]/g, function (d) { return String(d.charCodeAt(0) - 0x0660); })
      .replace(/[\u06F0-\u06F9]/g, function (d) { return String(d.charCodeAt(0) - 0x06F0); })
      .replace(/\s+/g, '')
      .toUpperCase();
  }
  function validTax(x){return x!==null&&x!==undefined&&x!==''&&Number.isFinite(Number(x))&&Number(x)>=0&&Number(x)<=100;}
  function cartTotals(cart,disc){
    var ownDisc=cart.map(function(l){return Math.round(Math.max(0,num(l.disc))*100);});
    var gross=cart.map(function(l,i){return linePi(l.price,l.qty,ownDisc[i]);});
    var totalGross=gross.reduce(function(a,c){return a+c;},0);
    var discount=Math.round(Math.max(0,Math.min(num(disc),totalGross/100))*100);
    var shopTax=validTax(S.settings.taxPct)?num(S.settings.taxPct):0, groups=new Map(), cumulative=0, lastDiscount=0;
    var lineTax=cart.map(function(){return 0;}), lineDisc=[];
    cart.forEach(function(l,i){cumulative+=gross[i];var now=totalGross?Math.round(discount*cumulative/totalGross):0;
      lineDisc[i]=((now-lastDiscount)+ownDisc[i])/100;
      var base=gross[i]-(now-lastDiscount);lastDiscount=now;
      var rate=validTax(l.taxPct)?num(l.taxPct):shopTax, grp=groups.get(rate)||{base:0,items:[]};grp.base+=base;grp.items.push([i,base]);groups.set(rate,grp);
    });
    var tax=0;groups.forEach(function(g,rate){var n=Math.round(g.base*rate/100),cum=0,last=0;tax+=n;g.items.forEach(function(i){cum+=i[1];var at=g.base?Math.round(n*cum/g.base):0;lineTax[i[0]]=(at-last)/100;last=at;});});
    return {sub:totalGross/100,disc:discount/100,tax:tax/100,total:(totalGross-discount+tax)/100,lineTax:lineTax,lineDisc:lineDisc};
  }
  function ensureCustomer(name, phone) {
    var n = String(name || '').trim();
    if (!n) return null;
    var c = null;
    for (var i = 0; i < S.customers.length; i++) if (S.customers[i].name === n) { c = S.customers[i]; break; }
    if (!c) { c = { id: 'c' + uid(8), name: n, phone: String(phone || '').trim(), createdAt: Date.now() }; S.customers.push(c); }
    else if (phone && !c.phone) c.phone = String(phone).trim();
    return c;
  }
  function customerOwed(id) {
    var owedPi = 0;
    S.sales.forEach(function (s) {
      if (s.voided || s.customerId !== id) return;
      var crPi = pi(saleCredit(s));
      if (crPi <= 0) return;
      owedPi += crPi;
      var totalPi = pi(s.total);
      S.returns.forEach(function (r) {
        if (r.voided || r.saleId !== s.id) return;
        owedPi -= r.credit != null ? pi(r.credit) : (totalPi ? Math.round(pi(r.total) * crPi / totalPi) : 0);
      });
    });
    S.vouchers.forEach(function (v) {
      if (v.voided) return;
      if (v.customerId === id && v.kind === 'in') owedPi -= pi(v.amount);
      if (v.customerId === id && v.kind === 'out' && v.toCustomer) owedPi += pi(v.amount);
    });
    /* رصيد العميل اللي ات رحّل من إقفال سنة سابقة */
    S.ledger.forEach(function (e) {
      if (e.type === 'opening' && e.customerId === id) owedPi += pi(num(e.amount));
    });
    return fromPi(owedPi);
  }
  function supplierOwed(name) {
    var n = String(name || '').trim(), owed = 0;
    S.purchases.forEach(function (p) {
      if (p.voided || String(p.supplier || '').trim() !== n) return;
      owed += num(p.total) - num(p.paid || 0);
    });
    S.purchaseReturns.forEach(function (r) { if (String(r.supplier || '').trim() === n) owed -= num(r.total); });
    S.vouchers.forEach(function (v) { if (v.voided) return; if (v.kind === 'out' && !v.toCustomer && String(v.party || '').trim() === n) owed -= num(v.amount); });
    /* رصيد المورد اللي ات رحّل من إقفال سنة سابقة */
    S.ledger.forEach(function (e) { if (e.type === 'opening' && e.supplierId === n) owed += num(e.amount); });
    return Math.round(owed * 100) / 100;
  }
  function customerSales(id) { return S.sales.filter(function (s) { return s.customerId === id; }); }

  function commitSale(sale,quote) {
    if(!unlocked()||!can('sell')||transactionBusy||!sale||!Array.isArray(sale.lines)||!sale.lines.length)return Promise.resolve(false);
    transactionBusy=true;
    var next=Object.assign({},S.seq), n=next.sale||1;
    var typed=normalizeNo(sale.no);
    if(typed){
      var clash=S.sales.filter(function(x){return normalizeNo(x.no)===typed;})[0];
      if(clash){transactionBusy=false;toast('الفاتورة رقم '+String(sale.no).trim()+' مسجلة بالفعل. اختار رقم تاني.');return Promise.resolve(false);}
      sale.no=String(sale.no).trim();
      var digits=parseInt(typed.replace(/[^0-9]/g,''),10);
      if(isFinite(digits)&&digits>=n)next.sale=digits+1; else next.sale=n+1;
    }else{
      next.sale=n+1;
      sale.no=docNo('sale',n);
    }
    var day=String(sale.date||'').trim()||todayISO();
    if(!/^\d{4}-\d{2}-\d{2}$/.test(day)){transactionBusy=false;toast('تاريخ الفاتورة مش صحيح. اختار التاريخ من التقويم.');return Promise.resolve(false);}
    if(day>todayISO()){transactionBusy=false;toast('مينفعش تسجل فاتورة بتاريخ لسه ماجاش.');return Promise.resolve(false);}
    if(S.settings.periodStart&&day<S.settings.periodStart){transactionBusy=false;toast('التاريخ ده قبل بداية السنة المالية ('+S.settings.periodStart+'). راجع الإقفال السنوي الأول.');return Promise.resolve(false);}
    sale.date=day;
    var salesLen=S.sales.length, ledgerLen=S.ledger.length, entries=[], posted=[];
    var cust=S.customers.slice(), c;
    if(sale.customer){
      var idx=cust.findIndex(function(x){return x.name===sale.customer;});
      if(idx<0){c={id:'c'+uid(12),name:sale.customer,phone:sale.phone||'',createdAt:Date.now()};cust.push(c);}
      else{c=cust[idx];if(sale.phone&&!c.phone){c=Object.assign({},c,{phone:sale.phone,updatedAt:Date.now()});cust[idx]=c;}}
      sale.customerId=c.id;
    }
    if(sale.paid==null)sale.paid=isCredit(sale.payment)?0:num(sale.total);
    if(!sale.by)sale.by=currentUserName();
    var grossRemaining=Math.round(sale.sub*100), taxRemaining=Math.round(sale.tax*100), paidRemaining=Math.round(salePaid(sale)*100), creditRemaining=Math.round(saleCredit(sale)*100);
    var subC=Math.round(sale.sub*100), accum=0, prevTax=0, prevPaid=0, prevCredit=0;
    sale.lines.forEach(function(l,i){
      var own=Array.isArray(sale.lineOwnDisc)?num(sale.lineOwnDisc[i]):0;
      var gross=linePi(l.price,l.qty,pi(own)), last=i===sale.lines.length-1;
      if(last)gross=grossRemaining;
      grossRemaining-=gross;accum+=gross;
      var share=subC>0?accum/subC:0;
      var tc=Array.isArray(sale.lineTax)?Math.round(sale.lineTax[i]*100):last?taxRemaining:Math.round(sale.tax*100*share)-prevTax;
      var pc=last?paidRemaining:Math.round(salePaid(sale)*100*share)-prevPaid;
      var cc=last?creditRemaining:Math.round(saleCredit(sale)*100*share)-prevCredit;
      prevTax+=tc;prevPaid+=pc;prevCredit+=cc;taxRemaining-=tc;paidRemaining-=pc;creditRemaining-=cc;
      l.tax=tc/100;if(Array.isArray(sale.lineDisc))l.disc=num(sale.lineDisc[i]);
      posted.push({id:'l'+uid(12),ts:Date.now(),type:'sale',ref:sale.no,docId:sale.id,date:sale.date,shiftId:sale.shiftId||'',productId:l.productId,name:l.name,qty:-num(l.qty),amount:gross/100,cost:Math.round(num(l.cost)*num(l.qty)*100)/100,payment:sale.payment,paidAmt:pc/100,creditAmt:cc/100});
    });
    function appendEntries(field,prior,added){
      var key=K[field], useMeta=lastSaved[key+'.meta']!==undefined, start=useMeta?Math.floor(prior.length/CHUNK):0;
      var tail=prior.slice(start*CHUNK).concat(added), n=Math.ceil((prior.length+added.length)/CHUNK);
      for(var i=start;i<n;i++)entries.push([chunkName(key,i),tail.slice((i-start)*CHUNK,(i-start+1)*CHUNK)]);
      entries.push([key+'.meta',{n:n,len:prior.length+added.length}]);
    }
    appendEntries('ledger',S.ledger,posted);appendEntries('sales',S.sales,[sale]);entries.push([K.seq,next]);
    if(c)entries.push([K.customers,cust]);
    var quotes=quote&&S.quotes.map(function(q){return q.id===quote.id?Object.assign({},q,{status:'converted',saleId:sale.id,convertedAt:Date.now(),updatedAt:Date.now()}):q;});
    if(quotes){var k=K.quotes,nq=Math.ceil(quotes.length/CHUNK);for(var i=0;i<nq;i++)entries.push([chunkName(k,i),quotes.slice(i*CHUNK,(i+1)*CHUNK)]);entries.push([k+'.meta',{n:nq,len:quotes.length}]);}
    return persistAtomic(entries).then(function(){
      if(S.sales.length!==salesLen||S.ledger.length!==ledgerLen){noteBroken('concurrent');return false;}
      posted.forEach(function(l){S.ledger.push(l);});S.sales.push(sale);S.seq=next;S.customers=cust;if(quotes)S.quotes=quotes;bump();return sale;
    }).catch(function(){toast('الفاتورة ما اتحفظتش. السلة لسه موجودة.');return false;}).then(function(v){transactionBusy=false;return v;});
  }
  function appendBook(entries,field,added){
    if(!added.length)return;
    var current=S[field],key=K[field];
    if(!chunks.has(field)){entries.push([key,current.concat(added)]);return;}
    var start=lastSaved[key+'.meta']===undefined?0:Math.floor(current.length/CHUNK);
    var tail=current.slice(start*CHUNK).concat(added), len=current.length+added.length,n=Math.ceil(len/CHUNK);
    for(var i=start;i<n;i++)entries.push([chunkName(key,i),tail.slice((i-start)*CHUNK,(i-start+1)*CHUNK)]);
    entries.push([key+'.meta',{n:n,len:len}]);
  }
  function bookTxn(entries,apply,msg){
    if(transactionBusy||!unlocked())return Promise.resolve(null);
    transactionBusy=true;
    return persistAtomic(entries).then(function(){var out=apply();bump();return out;},function(){toast(msg||'الحفظ ما كملش. البيانات زي ما هي.');return null;}).finally(function(){transactionBusy=false;});
  }
  function postRow(e){return Object.assign({id:'l'+uid(12),ts:Date.now()},e);}
  function commitPurchase(pur){
    if(!unlocked()||!can('buy')||transactionBusy||!pur||!Array.isArray(pur.lines)||!pur.lines.length)return Promise.resolve(null);
    var pending=new Map(),posted=[],next=Object.assign({},S.seq), total=0, d=new Date();
    var n=next.purchase||1;next.purchase=n+1;
    var doc=Object.assign({},pur,{no:'P'+String(d.getFullYear()).slice(2)+pad(d.getMonth()+1)+'-'+String(n).padStart(4,'0'),by:pur.by||currentUserName()});
    var lines=[];
    for(var i=0;i<pur.lines.length;i++){
      var l=pur.lines[i], p=productById(l.productId), qty=Number(l.qty), cost=Number(l.cost), price=l.price==null?null:Number(l.price);
      if(!p||!Number.isFinite(qty)||qty<=0||!Number.isFinite(cost)||cost<0||price!==null&&(!Number.isFinite(price)||price<0)){toast('راجع الصنف والكمية والسعر قبل الحفظ.');return Promise.resolve(null);}
      qty=Math.round(qty*1000)/1000;cost=Math.round(cost*100)/100;if(!qty)return Promise.resolve(null);
      var cur=pending.get(p.id)||{p:Object.assign({},p),q:qtyOf(p)};
      var cents=Math.round(cost*qty*100), q1=cur.q+qty;
      cur.p.cost=Math.round((q1>0?((cur.q*num(cur.p.cost))+cost*qty)/q1:cost)*100)/100;
      cur.p.updatedAt=Date.now();if(price!==null)cur.p.price=Math.round(price*100)/100;cur.q=q1;pending.set(p.id,cur);
      total+=cents;lines.push(Object.assign({},l,{qty:qty,cost:cost,name:p.name,costBefore:Math.round(num(p.cost)*100)/100,qtyBefore:qtyOf(p)}));
      posted.push(postRow({type:'purchase',ref:doc.no,docId:doc.id,date:doc.date,productId:p.id,name:p.name,qty:qty,amount:cents/100,cost:0}));
    }
    /* ضريبة المدخلات: بتتحسب على صافي الفاتورة، والمخزون بيفضل بصافي السعر
       عشان الضريبة تتخصم ومتتحملش على تكلفة البضاعة. الفواتير القديمة مفيهاش
       taxPct فبتفضل زي ما هي بالظبط (ضريبة صفر). */
    var taxRate = Math.min(100, Math.max(0, num(pur.taxPct)));
    var taxCents = taxRate > 0 && total > 0 ? Math.round(total * taxRate / 100) : 0;
    doc.lines=lines;doc.taxPct=taxRate;doc.net=total/100;doc.tax=taxCents/100;doc.total=r2(total/100+taxCents/100);
    var products=S.products.map(function(p){return pending.has(p.id)?pending.get(p.id).p:p;});
    var entries=productChunkEntries(products);entries.push([K.seq,next]);appendBook(entries,'purchases',[doc]);appendBook(entries,'ledger',posted);
    return bookTxn(entries,function(){S.products=products;productMap=null;productDirty=false;S.seq=next;S.purchases.push(doc);posted.forEach(function(r){S.ledger.push(r);});return doc;},'فاتورة الشراء ما اتحفظتش. المسودة لسه موجودة.');
  }
  /* ---------- purchase returns (goods back to the supplier) ---------- */
  function purchaseReturnedQty(purId, productId) {
    var q = 0;
    S.purchaseReturns.forEach(function (r) {
      if (r.purchaseId !== purId) return;
      (r.lines || []).forEach(function (l) { if (l.productId === productId) q += num(l.qty); });
    });
    return q;
  }
  function commitPurchaseReturn(pur,items){
    if(!unlocked()||!can('buy')||transactionBusy||!pur||pur.voided||!Array.isArray(items))return Promise.resolve(null);
    var sold=new Map(), asked=new Map();
    (pur.lines||[]).forEach(function(l){var r=sold.get(l.productId)||{qty:0,amount:0,name:l.name};r.qty+=num(l.qty);r.amount+=Math.round(num(l.qty)*num(l.cost)*100);sold.set(l.productId,r);});
    items.forEach(function(i){var q=Number(i.qty);if(q>0&&Number.isFinite(q))asked.set(i.productId,(asked.get(i.productId)||0)+q);});
    var next=Object.assign({},S.seq), lines=[], total=0;
    var n=next.purchaseReturn||1;next.purchaseReturn=n+1;
    var ret={by:currentUserName(),id:'pr'+uid(12),no:'PR'+String(next.purchaseReturn).padStart(4,'0'),purchaseId:pur.id,purchaseNo:pur.no,supplier:pur.supplier||'',date:todayISO(),ts:Date.now()};
    var posted=[];
    asked.forEach(function(q,id){var r=sold.get(id);if(!r||!(r.qty>0))return;
      var already=purchaseReturnedQty(pur.id,id), end=Math.min(r.qty,already+q);
      var qty=Math.round((end-already)*1000)/1000;if(!(qty>0))return;
      var amount=Math.round(r.amount*end/r.qty)-Math.round(r.amount*already/r.qty);
      lines.push({productId:id,name:r.name,qty:qty,cost:amount/(100*qty)});total+=amount;
      posted.push(postRow({type:'purchase_return',ref:ret.no,docId:ret.id,date:ret.date,productId:id,name:r.name,qty:-qty,amount:-amount/100,cost:0,memo:ret.supplier}));
    });
    if(!lines.length){toast('مفيش كمية صالحة.');return Promise.resolve(null);}
    /* المرتجع بيتسجل بنفس نسبة ضريبة الفاتورة الأصلية */
    var prRate = Math.min(100, Math.max(0, num(pur.taxPct)));
    var prNet = total/100;
    var prTax = prRate > 0 ? Math.round(prNet * prRate) / 100 : 0;
    ret.lines=lines;ret.taxPct=prRate;ret.net=prNet;ret.tax=prTax;ret.total=r2(prNet+prTax);
    var entries=[[K.seq,next]];appendBook(entries,'purchaseReturns',[ret]);appendBook(entries,'ledger',posted);
    return bookTxn(entries,function(){S.seq=next;S.purchaseReturns.push(ret);posted.forEach(function(r){S.ledger.push(r);});return ret;},'مرتجع الشراء ما اتحفظش.');
  }
  function purchaseReturnsOf(purId) { return S.purchaseReturns.filter(function (r) { return r.purchaseId === purId; }); }

  /* ---------- stock count ---------- */
  function stockCountRows() {
    return S.products.map(function (p) {
      return { productId: p.id, name: p.name, unit: p.unit || 'قطعة', system: qtyOf(p), counted: null, diff: 0 };
    });
  }
  function commitStockCount(entries,note){
    if(!unlocked()||!can('count')||transactionBusy)return Promise.resolve(null);
    var next=Object.assign({},S.seq),n=(next.count||0)+1,date=todayISO(),ref='CNT-'+date.replace(/-/g,'')+'-'+String(n).padStart(3,'0'),rows=[],seen=new Set();
    for(var i=0;i<entries.length;i++){
      var e=entries[i],p=productById(e.productId),count=Number(e.counted);
      if(!p||seen.has(p.id)||e.counted===''||!Number.isFinite(count)||count<0)return Promise.resolve(null);
      seen.add(p.id);var before=qtyOf(p);if(typeof e.before==='number'&&e.before!==before)return Promise.resolve({changed:true});
      var diff=Math.round((count-before)*1000)/1000;
      if(diff)rows.push(postRow({type:'adjust',ref:ref,docId:ref,date:date,productId:p.id,name:p.name,qty:diff,amount:0,cost:0,memo:note||'جرد يدوي',by:currentUserName()}));
    }
    if(!rows.length)return Promise.resolve({ref:'',posted:0,diffs:0});
    next.count=n;var writes=[[K.seq,next]];appendBook(writes,'ledger',rows);
    return bookTxn(writes,function(){S.seq=next;rows.forEach(function(row){S.ledger.push(row);});return {ref:ref,posted:rows.length,diffs:rows.length};},'الجرد ما اتحفظش. الكميات اللي كتبتها لسه موجودة.');
  }

  /* ---------- prices and units ---------- */
  function priceFor(p, tier) {
    if (!p) return 0;
    if(tier==='level3'&&num(p.price3)>0)return num(p.price3);
    if(tier==='wholesale'&&num(p.price2)>0)return num(p.price2);
    return num(p.price);
  }
  function customerTier(c) { return c && c.tier === 'wholesale' ? 'wholesale' : 'retail'; }
  var DECIMAL_UNITS = ['كجم', 'كيلو', 'كيلوجرام', 'كيلو جرام', 'جرام', 'متر', 'لتر', 'طن'];
  function isDecimalUnit(u) { return DECIMAL_UNITS.indexOf(String(u || '').trim()) >= 0; }
  function fmtQty(q) {
    var v = Math.round(num(q) * 1000) / 1000;
    return (v % 1 === 0) ? String(v) : String(v).replace(/0+$/, '').replace(/\.$/, '');
  }

  function returnedQty(saleId, productId) {
    var q = 0;
    S.returns.forEach(function (r) {
      if (r.voided || r.saleId !== saleId) return;
      (r.lines || []).forEach(function (l) { if (l.productId === productId) q += num(l.qty); });
    });
    return q;
  }
  function returnsOfSale(saleId) { return S.returns.filter(function (r) { return r.saleId === saleId && !r.voided; }); }
  function commitReturn(sale,items) {
    if(!unlocked()||!can('return')||transactionBusy||!sale||sale.voided)return Promise.resolve(null);
    var groups=new Map(), requests=new Map(), cents=function(n){return Math.round(num(n)*100);};
    (sale.lines||[]).forEach(function(l){
      var g=groups.get(l.productId)||{qty:0,gross:0,cost:0,tax:0,disc:0,name:l.name};
      g.qty=Math.round((g.qty+num(l.qty))*1000)/1000;g.gross+=linePi(l.price,l.qty,0);g.tax+=cents(l.tax);g.disc+=cents(l.disc);g.cost+=linePi(l.cost,l.qty,0);groups.set(l.productId,g);
    });
    items.forEach(function(i){var n=num(i.qty);if(n>0&&Number.isFinite(n))requests.set(i.productId,Math.round(((requests.get(i.productId)||0)+n)*1000)/1000);});
    var total=cents(sale.total), tax=cents(sale.tax), discount=cents(sale.disc), paid=cents(salePaid(sale));
    var gross=0;groups.forEach(function(g){gross+=g.gross;});
    if(total<0||tax<0||discount<0||paid<0||paid>total||(gross===0&&total!==0))return Promise.resolve({blocked:true});
    var cum=0, lines=[], sums={sub:0,disc:0,tax:0,total:0,paid:0};
    groups.forEach(function(g,id){
      var start=gross?cum/gross:0;cum+=g.gross;var end=gross?cum/gross:0;
      var already=returnedQty(sale.id,id), asked=requests.get(id)||0;
      var from=g.qty?already/g.qty:0,to=g.qty?Math.min(g.qty,already+asked)/g.qty:0;
      var hasAllocation=Array.isArray(sale.lineTax)&&Array.isArray(sale.lineDisc);
      var cap=hasAllocation?(g.gross-g.disc+g.tax):(Math.round(total*end)-Math.round(total*start));
      var totalBefore=hasAllocation?(sums.capacity||0):Math.round(total*start);sums.capacity=totalBefore+cap;
      if(!asked||to<=from)return;
      function portion(n){var cap=Math.round(n*end)-Math.round(n*start);return Math.round(cap*to)-Math.round(cap*from);}
      var q=Math.round((to-from)*g.qty*1000)/1000;if(!(q>0))return;
      var d=Array.isArray(sale.lineDisc)?Math.round(g.disc*to)-Math.round(g.disc*from):portion(discount);
      var t=Array.isArray(sale.lineTax)?Math.round(g.tax*to)-Math.round(g.tax*from):portion(tax);
      var fromMoney=totalBefore+Math.round(cap*from),toMoney=totalBefore+Math.round(cap*to);
      var money=toMoney-fromMoney,cash=total?Math.round(toMoney*paid/total)-Math.round(fromMoney*paid/total):0;
      var sub=money-t+d, c=(Math.round(g.cost*to)-Math.round(g.cost*from))/(100*q);
      sums.sub+=sub;sums.disc+=d;sums.tax+=t;sums.total+=money;sums.paid+=cash;
      lines.push({productId:id,name:g.name||'',qty:q,price:sub/(100*q),cost:c,sub:sub/100,disc:d/100,tax:t/100,total:money/100,paid:cash/100,credit:(money-cash)/100});
    });
    if(!lines.length)return Promise.resolve(null);
    var prior=returnsOfSale(sale.id), prevTotal=0,prevPaid=0;
    prior.forEach(function(r){prevTotal+=cents(r.total);prevPaid+=r.paid!=null?cents(r.paid):(total?Math.round(cents(r.total)*paid/total):0);});
    if(sums.total<0||sums.paid<0||sums.paid>sums.total||prevTotal+sums.total>total||prevPaid+sums.paid>paid||(prevTotal-prevPaid)+(sums.total-sums.paid)>total-paid)return Promise.resolve({blocked:true});
    var shift=currentShift();
    var ret={by:currentUserName(),id:'r'+uid(12),no:'R'+String(S.seq.sale).padStart(4,'0')+'-'+String(S.returns.length+1).padStart(3,'0'),saleId:sale.id,saleNo:sale.no,date:todayISO(),ts:Date.now(),customer:sale.customer||'',customerId:sale.customerId||'',lines:lines,sub:sums.sub/100,disc:sums.disc/100,tax:sums.tax/100,total:sums.total/100,paid:sums.paid/100,credit:(sums.total-sums.paid)/100};
    var led=lines.map(function(l){return {id:'l'+uid(12),ts:ret.ts,type:'return',ref:ret.no,docId:ret.id,date:ret.date,saleRef:sale.no,shiftId:shift?shift.id:'',productId:l.productId,name:l.name,qty:l.qty,amount:-l.total,cost:-cents(l.cost*l.qty)/100,payment:sale.payment,paidAmt:-l.paid,creditAmt:-l.credit};});
    var entries=[];
    function add(field,added){var current=S[field],key=K[field],len=current.length+added.length,start=lastSaved[key+'.meta']===undefined?0:Math.floor(current.length/CHUNK),tail=current.slice(start*CHUNK).concat(added),n=Math.ceil(len/CHUNK);for(var i=start;i<n;i++)entries.push([chunkName(key,i),tail.slice((i-start)*CHUNK,(i-start+1)*CHUNK)]);entries.push([key+'.meta',{n:n,len:len}]);}
    add('returns',[ret]);add('ledger',led);transactionBusy=true;
    return persistAtomic(entries).then(function(){S.returns.push(ret);led.forEach(function(l){S.ledger.push(l);});bump();return ret;},function(){toast('المرتجع ما اتحفظش.');return null;}).finally(function(){transactionBusy=false;});
  }
  /* ---------- voiding (kept distinct from deleting) ---------- */
  /* a void posts mirror lines against the original document. The original stays
     in the ledger, so the books show the document and its cancellation and the net
     effect is zero. Nothing is rewritten or removed. */
  function mirrorLines(ref, type, newRef, memo) {
    var made = [];
    S.ledger.forEach(function (e) {
      if (e.ref !== ref || e.type === type) return;
      made.push(addLedger({
        type: type, ref: newRef, docId: e.docId, date: todayISO(), ts: Date.now(),
        productId: e.productId, name: e.name, qty: -num(e.qty), amount: -num(e.amount),
        cost: -num(e.cost), payment: e.payment, paidAmt: -num(e.paidAmt || 0), creditAmt: -num(e.creditAmt || 0),
        shiftId: e.shiftId || '', memo: memo || '', voidOf: e.ref
      }));
    });
    return made;
  }
  function voidSale(id, reason) {
    if (!can('voidDoc') || !unlocked() || transactionBusy) return { blocked: 'الإلغاء للمدير بس' };
    var sale = null;
    for (var i = 0; i < S.sales.length; i++) if (S.sales[i].id === id) sale = S.sales[i];
    if (!sale || sale.voided) return null;
    var liveRet = returnsOfSale(id);
    if (liveRet.length) return { blocked: 'الفاتورة عليها مرتجع ' + liveRet.map(function (r) { return r.no; }).join('، ') + ' — الغِ المرتجع الأول' };
    var ref = 'VOID-' + sale.no;
    mirrorLines(sale.no, 'void', ref, reason || 'إلغاء فاتورة');
    sale.voided = true; sale.voidedAt = Date.now(); sale.updatedAt = Date.now(); sale.voidReason = String(reason || ''); sale.voidRef = ref; sale.voidedBy = currentUserName();
    save();
    return sale;
  }
  function voidReturn(id, reason) {
    if (!can('voidDoc') || !unlocked() || transactionBusy) return { blocked: 'الإلغاء للمدير بس' };
    var ret = null;
    for (var i = 0; i < S.returns.length; i++) if (S.returns[i].id === id) ret = S.returns[i];
    if (!ret || ret.voided) return null;
    var ref = 'VOID-' + ret.no;
    mirrorLines(ret.no, 'void', ref, reason || 'إلغاء مرتجع');
    ret.voided = true; ret.voidedAt = Date.now(); ret.updatedAt = Date.now(); ret.voidReason = String(reason || ''); ret.voidRef = ref; ret.voidedBy = currentUserName();
    save();
    return ret;
  }
  function applyBookChange(data,msg){
    if(transactionBusy||!unlocked())return Promise.resolve(null);
    transactionBusy=true;
    return applyPayload(data).then(function(){return true;},function(){toast(msg);return null;}).finally(function(){transactionBusy=false;});
  }
  function voidVoucher(id,reason){
    if(!can('voidDoc')||!unlocked()||transactionBusy)return Promise.resolve(null);
    var v=S.vouchers.find(function(x){return x.id===id&&!x.voided;});
    if(!v)return Promise.resolve(null);
    var doc=Object.assign({},v,{voided:true,voidedAt:Date.now(),updatedAt:Date.now(),voidReason:String(reason||''),voidedBy:currentUserName()});
    return applyBookChange({vouchers:S.vouchers.map(function(x){return x.id===id?doc:x;})},'السند ما اتلغاش.').then(function(ok){return ok?doc:null;});
  }
  function voidPurchase(id,reason){
    if(!can('voidDoc')||!unlocked()||transactionBusy)return Promise.resolve(null);
    var pur=S.purchases.find(function(x){return x.id===id&&!x.voided;});
    if(!pur)return Promise.resolve(null);
    if(purchaseReturnsOf(id).length)return Promise.resolve({blocked:'عليها مرتجع. الغِ المرتجع الأول.'});
    var ref='VOID-'+pur.no, rows=S.ledger.filter(function(e){return e.docId===id&&e.type==='purchase';}).map(function(e){return postRow({type:'void',ref:ref,docId:id,date:todayISO(),productId:e.productId,name:e.name,qty:-num(e.qty),amount:-num(e.amount),cost:-num(e.cost),memo:reason||'',voidOf:e.ref});});
    var doc=Object.assign({},pur,{voided:true,voidedAt:Date.now(),updatedAt:Date.now(),voidReason:String(reason||''),voidRef:ref,voidedBy:currentUserName()});
    var entries=[];appendBook(entries,'ledger',rows);
    /* إرجاع تكلفة الصنف زي ما كانت قبل الفاتورة دي، مع إعادة تشغيل أي مشترى بعدها */
    var touched={};pur.lines.forEach(function(l){touched[l.productId]=1;});
    var idxVoid=S.purchases.findIndex(function(x){return x.id===id;});if(idxVoid<0)idxVoid=S.purchases.length;
    var costFix={};
    Object.keys(touched).forEach(function(pid){
      var base=null;
      (pur.lines||[]).forEach(function(l){if(l.productId===pid)base=l;});
      if(!base||base.costBefore==null)return;
      var cost=num(base.costBefore), qty=num(base.qtyBefore);
      S.purchases.filter(function(x,i){return !x.voided&&x.id!==id&&i>idxVoid;})
        .forEach(function(x){
          var ln=(x.lines||[]).filter(function(l){return l.productId===pid;})[0];
          if(!ln||ln.costBefore==null){cost=null;return;}
          if(cost==null)return;
          var q1=qty+num(ln.qty);
          cost=q1>0?((qty*cost)+(num(ln.cost)*num(ln.qty)))/q1:num(ln.cost);
          qty=q1;
        });
      if(cost!=null&&isFinite(cost))costFix[pid]=Math.round(cost*100)/100;
    });
    var fixedProducts=S.products.map(function(p){return costFix[p.id]!=null?Object.assign({},p,{cost:costFix[p.id],updatedAt:Date.now()}):p;});
    if(Object.keys(costFix).length)Array.prototype.push.apply(entries,productChunkEntries(fixedProducts));
    var purchases=S.purchases.map(function(p){return p.id===id?doc:p;}), key=K.purchases;
    var idx=purchases.findIndex(function(x){return x.id===id;});
    if(lastSaved[key+'.meta']===undefined){var n=Math.ceil(purchases.length/CHUNK);for(var i=0;i<n;i++)entries.push([chunkName(key,i),purchases.slice(i*CHUNK,(i+1)*CHUNK)]);entries.push([key+'.meta',{n:n,len:purchases.length}]);}
    else{var i=Math.floor(idx/CHUNK);entries.push([chunkName(key,i),purchases.slice(i*CHUNK,(i+1)*CHUNK)]);}
    return bookTxn(entries,function(){S.purchases=purchases;S.products=fixedProducts;productMap=null;productDirty=false;rows.forEach(function(r){S.ledger.push(r);});return doc;},'فاتورة الشراء ما اتلغتش.');
  }
  function liveSales() { return S.sales.filter(function (s) { return !s.voided; }); }
  function liveVouchers() { return S.vouchers.filter(function (v) { return !v.voided; }); }
  function liveReturns() { return S.returns.filter(function (r) { return !r.voided; }); }
  function livePurchases() { return S.purchases.filter(function (p) { return !p.voided; }); }

  /* ---------- categories, bulk prices, damaged stock ---------- */
  function categories(){
    var seen=new Map();(Array.isArray(S.settings.stockCategories)?S.settings.stockCategories:[]).concat(S.products.map(function(p){return p.category;})).forEach(function(x){var c=String(x||'').trim();if(c&&!seen.has(c.toLocaleLowerCase()))seen.set(c.toLocaleLowerCase(),c);});
    return Array.from(seen.values()).sort(function(a,b){return a.localeCompare(b,'ar');});
  }
  function addCategory(label){
    if(!unlocked()||!can('editProduct')||transactionBusy)return Promise.resolve({error:'permission'});
    var name=String(label||'').trim().replace(/\s+/g,' ');
    if(!name||name.length>70)return Promise.resolve({error:'name'});
    if(categories().some(function(x){return x.trim().replace(/\s+/g,' ').toLocaleLowerCase()===name.toLocaleLowerCase();}))return Promise.resolve({error:'duplicate'});
    var list=Array.isArray(S.settings.stockCategories)?S.settings.stockCategories:[], settings=Object.assign({},S.settings,{stockCategories:list.concat(name)});
    return bookTxn([[K.settings,settings]],function(){S.settings=settings;return {name:name};},'التصنيف ما اتحفظش.');
  }
  function bulkPriceEdit(ids, pct, roundTo) {
    var n = 0, r = num(roundTo) || 0;
    S.products.forEach(function (p) {
      if (ids && ids.length && ids.indexOf(p.id) < 0) return;
      var v = num(p.price) * (1 + num(pct) / 100);
      if (r > 0) v = Math.round(v / r) * r;
      else v = Math.round(v * 100) / 100;
      if (v !== num(p.price)) { p.price=v;p.updatedAt=Date.now();n++; }
    });
    if(n)touchProducts();
    save();
    try { if (n) logChange('أسعار', 'تغيير جماعي', '', 'نسبة ' + pct + '% على ' + n + ' صنف'); } catch (e) { }
    return n;
  }
  function damagedStock(productId, qty, note) {
    var p = productById(productId);
    if (!p || !(num(qty) > 0)) return null;
    var ref = 'DMG-' + todayISO().replace(/-/g, '') + '-' + String((S.seq.damage = (S.seq.damage || 0) + 1)).padStart(3, '0');
    addLedger({ type: 'damage', ref: ref, docId: ref, date: todayISO(), productId: p.id, name: p.name, qty: -num(qty), amount: 0, cost: 0, memo: note || 'تالف', by: currentUserName() });
    save();
    return { ref: ref, product: p.name, qty: num(qty) };
  }
  function transferCustomerCredit(fromId, toId, amount, note) {
    var from = null, to = null;
    S.customers.forEach(function (c) { if (c.id === fromId) from = c; if (c.id === toId) to = c; });
    if (!from || !to || fromId === toId) return null;
    var amt = Math.round(num(amount) * 100) / 100;
    if (!(amt > 0)) return null;
    var ref = 'TRF-' + todayISO().replace(/-/g, '') + '-' + String((S.seq.transfer = (S.seq.transfer || 0) + 1)).padStart(3, '0');
    S.vouchers.push({ id: 'v' + uid(9), no: ref + 'A', kind: 'in', date: todayISO(), ts: Date.now(), amount: amt, payment: 'credit', party: from.name, customerId: from.id, ref: 'تحويل إلى ' + to.name, note: note || '', transfer: ref });
    S.vouchers.push({ id: 'v' + uid(9), no: ref + 'B', kind: 'out', date: todayISO(), ts: Date.now(), amount: amt, payment: 'credit', party: to.name, customerId: to.id, ref: 'تحويل من ' + from.name, note: note || '', transfer: ref, toCustomer: to.id });
    save();
    return { ref: ref, amount: amt, from: from.name, to: to.name };
  }

  function addExpense(e){
    if(!unlocked()||!can('expenses')||transactionBusy||!e)return Promise.resolve(null);
    var amt=Math.round(Number(e.amount)*100)/100, cat=String(e.cat||'').trim();
    if(!(amt>0)||!Number.isFinite(amt)||!cat){toast('اكتب البند ومبلغ أكبر من صفر.');return Promise.resolve(null);}
    /* 133: مفيش مصروف من غير تاريخ. فاضي = النهاردة، ومستحيل = رفض */
    var dt=String(e.date||'').slice(0,10);
    if(!dt)dt=todayISO();
    else if(!isRealDate(dt)){toast('التاريخ ده مش يوم حقيقي — اكتب التاريخ صح أو سيبه فاضي وهيتحسب النهاردة');return Promise.resolve(null);}
    /* المصروف بيتسجل بطريقة دفعه: كاش أو بنك أو محفظة. القديم من غير طريقة = كاش زي ما كان. */
    var method = (e.method === 'bank' || e.method === 'wallet') ? e.method : 'cash';
    /* ضريبة المصروف: المبلغ اللي بيدخله هو الإجمالي، والضريبة بتتستخرج منه
       وبتتسجل مدخلات على حساب الضريبة، والباقي مصروف. من غير نسبة = زي الأول بالظبط. */
    var vatPct = Math.min(100, Math.max(0, num(e.taxPct)));
    var taxAmt = vatPct > 0 && amt > 0 ? r2(amt * vatPct / (100 + vatPct)) : 0;
    var netAmt = r2(amt - taxAmt);
    var acc = String(e.account || '').trim();
    if (acc && !expenseAccounts().some(function (a) { return a.code === acc; })) acc = '';
    if (!acc) acc = '6000';
    var doc=Object.assign({},e,{id:e.id||('e'+uid(12)),date:dt,by:e.by||currentUserName(),ts:Date.now(),cat:cat,amount:amt,method:method,taxPct:vatPct,tax:taxAmt,net:netAmt,account:acc});
    var row=postRow({type:'expense',ref:doc.id,docId:doc.id,date:doc.date,amount:amt,name:cat}), entries=[];
    appendBook(entries,'expenses',[doc]);appendBook(entries,'ledger',[row]);
    return bookTxn(entries,function(){S.expenses.push(doc);S.ledger.push(row);return doc;},'المصروف ما اتحفظش.');
  }
  function delExpense(id){
    if(!can('expenses')||!unlocked()||transactionBusy||!S.expenses.some(function(e){return e.id===id;}))return Promise.resolve(null);
    var expenses=S.expenses.filter(function(e){return e.id!==id;});
    var ledger=S.ledger.filter(function(e){return !(e.type==='expense'&&(e.docId===id||e.ref===id));});
    return applyBookChange({expenses:expenses,ledger:ledger},'المصروف ما اتمسحش.');
  }
  function delSale(id) {
    var s = S.sales.filter(function (x) { return x.id === id; })[0];
    if (!s) return;
    S.sales = S.sales.filter(function (x) { return x.id !== id; });
    removeDoc(s.no);
    S.returns.filter(function (r) { return r.saleId === id; }).forEach(function (r) { removeDoc(r.no); });
    S.returns = S.returns.filter(function (r) { return r.saleId !== id; });
    save();
  }
  function commitProduct(p,quantity,isNew){
    if(!unlocked()||!can('editProduct')||transactionBusy)return Promise.resolve(null);
    var old=productById(p.id);if((isNew&&old)||(!isNew&&!old))return Promise.resolve(null);
    var next=isNew?S.products.concat([p]):S.products.map(function(x){return x.id===p.id?p:x;});
    var entries=productChunkEntries(next), before=old?qtyOf(old):0;
    var delta=quantity===null?0:Math.round((quantity-before)*1000)/1000, row=delta?postRow({type:isNew?'opening_stock':'adjust',ref:isNew?'OPEN-'+periodStart():'ADJ-'+p.id,date:isNew?periodStart():todayISO(),productId:p.id,name:p.name,qty:delta,amount:isNew?r2(delta*num(p.cost)):0,cost:isNew?num(p.cost):0,memo:isNew?'رصيد افتتاحي':'جرد',by:currentUserName()}):null;
    if(row)appendBook(entries,'ledger',[row]);
    return bookTxn(entries,function(){
      S.products=next;productMap=null;productDirty=false;if(row)S.ledger.push(row);
      /* سجل التغيير: السعر والتكلفة قبل وبعد */
      try {
        if(!old) logChange('صنف جديد', p.name, '', 'الكمية ' + (Number(quantity) || 0));
        else {
          var ch=[];
          if(Math.round(num(old.price)*100)!==Math.round(num(p.price)*100)) ch.push('السعر ' + num(old.price) + ' ← ' + num(p.price));
          if(Math.round(num(old.cost)*100)!==Math.round(num(p.cost)*100)) ch.push('التكلفة ' + num(old.cost) + ' ← ' + num(p.cost));
          if(String(old.name||'')!==String(p.name||'')) ch.push('الاسم: ' + old.name + ' ← ' + p.name);
          if(ch.length) logChange('صنف', p.name, '', ch.join(' · '));
        }
      } catch(e) { }
      return p;
    },'الصنف ما اتحفظش.');
  }
  function adjustStock(p, newQty, reason) {
    var diff = num(newQty) - qtyOf(p);
    if (Math.abs(diff) < 0.001) return;
    addLedger({ type: 'adjust', ref: 'ADJ-' + p.id, date: todayISO(), productId: p.id, name: p.name, qty: diff, amount: 0, cost: 0, memo: reason || '', by: currentUserName() });
    save();
  }
  function stockMove(productId, delta, reason) {
    var p = productById(productId);
    if (!p) return;
    p.qty = Math.round((num(p.qty) + delta) * 100) / 100;
    save();
  }

  /* ---------- accounting ---------- */
  /* every number in the reports comes from the ledger, never from a parallel total */
  function rangeDates(range) {
    var t = todayISO(), d = new Date();
    d.setHours(0, 0, 0, 0);
    if (range === 'today') return { from: t, to: t };
    if (range === 'week') { var w = new Date(d); w.setDate(w.getDate() - 6); return { from: todayISO(w), to: t }; }
    if (range === 'month') { var m = new Date(d); m.setDate(m.getDate() - 29); return { from: todayISO(m), to: t }; }
    return { from: '2000-01-01', to: '9999-12-31' };
  }
  function summary(range) {
    var rd = rangeDates(range);
    var pl = incomeStatement(rd.from, rd.to);
    var pur = 0, count = 0, by = {};
    var seenSales = {}, voided = {};
    S.ledger.forEach(function (e) { if (e.type === 'void' && e.voidOf) voided[e.voidOf] = 1; });
    S.ledger.forEach(function (e) {
      if (!inRange(e.date, range)) return;
      if (e.type === 'sale') {
        payBucketAdd(by, e);
        if (!seenSales[e.ref] && !voided[e.ref]) { seenSales[e.ref] = 1; count++; }
      } else if (e.type === 'purchase' || e.type === 'purchase_return') pur += num(e.amount);
      else if (e.type === 'void') { if (!num(e.cost) && !num(e.amount)) pur += num(e.amount); payBucketAdd(by, e); }
      else if (e.type === 'return') payBucketAdd(by, e);
    });
    var pt = payTotals(by);
    return {
      count: count, sales: pl.revenue, discounts: pl.returns, netSales: pl.netSales,
      cogs: pl.cogs, gross: pl.gross, purchases: pur, expenses: pl.expensesTotal, net: pl.net,
      cash: pt.cash, credit: pt.credit, electronic: pt.electronic, collected: pt.collected, by: pt.by
    };
  }
  function between(iso, from, to) { return iso >= from && iso <= to; }
  function summaryBetween(from, to) {
    var pl = incomeStatement(from, to);
    var o = { sales: 0, cogs: 0, purchases: 0, expenses: 0, count: 0, returns: 0, by: {} };
    var seen = {}, voided2 = {};
    S.ledger.forEach(function (e) { if (e.type === 'void' && e.voidOf) voided2[e.voidOf] = 1; });
    S.ledger.forEach(function (e) {
      if (!between(e.date, from, to)) return;
      if (e.type === 'sale') {
        payBucketAdd(o.by, e);
        if (!seen[e.ref] && !voided2[e.ref]) { seen[e.ref] = 1; o.count++; }
      } else if (e.type === 'purchase' || e.type === 'purchase_return') o.purchases += num(e.amount);
      else if (e.type === 'void') { if (!num(e.cost) && !num(e.amount)) o.purchases += num(e.amount); payBucketAdd(o.by, e); }
      else if (e.type === 'return') payBucketAdd(o.by, e);
    });
    var pt = payTotals(o.by);
    o.cash = pt.cash; o.credit = pt.credit; o.electronic = pt.electronic; o.collected = pt.collected; o.by = pt.by;
    o.sales = pl.revenue; o.discounts = pl.returns; o.netSales = pl.netSales;
    o.cogs = pl.cogs; o.gross = pl.gross; o.expenses = pl.expensesTotal; o.net = pl.net;
    o.returns = pl.returns;
    return o;
  }
  /* ---------- chart of accounts and the journal ---------- */
  /* The journal is derived from the documents themselves, so it can never drift
     away from what was sold, bought or paid: every report reads the same books. */
  var ACCOUNTS = [
    { code: '1000', name: 'النقدية بالصندوق', type: 'asset' },
    { code: '1010', name: 'البنك والبطاقة', type: 'asset' },
    { code: '1020', name: 'المحافظ الإلكترونية', type: 'asset' },
    { code: '1100', name: 'العملاء (مدينون)', type: 'asset' },
    { code: '1150', name: 'سلف الموظفين', type: 'asset' },
    { code: '1200', name: 'المخزون', type: 'asset' },
    { code: '2000', name: 'الموردون (دائنون)', type: 'liability' },
    { code: '2200', name: 'رواتب مستحقة', type: 'liability' },
    { code: '2100', name: 'ضريبة القيمة المضافة المستحقة', type: 'liability' },
    { code: '3000', name: 'رأس المال', type: 'equity' },
    { code: '3100', name: 'أرباح محتجزة', type: 'equity' },
    { code: '4000', name: 'المبيعات', type: 'revenue' },
    { code: '4100', name: 'مرتجعات وخصومات المبيعات', type: 'revenue' },
    { code: '5000', name: 'تكلفة المبيعات', type: 'expense' },
    { code: '6000', name: 'مصروفات تشغيلية', type: 'expense' },
    { code: '6100', name: 'الرواتب والأجور', type: 'expense' },
    { code: '7000', name: 'توالف', type: 'expense' },
    { code: '7100', name: 'فروق الجرد', type: 'expense' }
  ];
  /* حسابات فرعية: بتتضاف تحت حساب موجود (زي 6000) من غير ما تتغير أكواد البرنامج.
     الكود بيبقى 6 أرقام: الأربعة بتوع الأب + رقمين. أي حساب فرعي بياخد نوع الأب. */
  function subAccounts() {
    var l = (S.settings && S.settings.subAccounts) || [];
    return Array.isArray(l) ? l : [];
  }
  function parentCode(code) {
    var c = String(code || '');
    return c.length === 6 ? c.slice(0, 4) : '';
  }
  function accountName(code) {
    for (var i = 0; i < ACCOUNTS.length; i++) if (ACCOUNTS[i].code === code) return ACCOUNTS[i].name;
    var subs = subAccounts();
    for (var j = 0; j < subs.length; j++) if (subs[j].code === code) return subs[j].name;
    var p = parentCode(code);
    if (p) return accountName(p);
    return code;
  }
  function accountType(code) {
    for (var i = 0; i < ACCOUNTS.length; i++) if (ACCOUNTS[i].code === code) return ACCOUNTS[i].type;
    var p = parentCode(code);
    if (p) return accountType(p);
    return '';
  }
  function expenseAccounts() {
    var out = [];
    ACCOUNTS.forEach(function (a) { if (a.type === 'expense' && a.code !== '5000') out.push({ code: a.code, name: a.name, parent: '' }); });
    subAccounts().forEach(function (s) { if (accountType(s.parent) === 'expense' && s.parent !== '5000') out.push({ code: s.code, name: s.name, parent: s.parent }); });
    return out;
  }
  function addSubAccount(name, parent) {
    var nm = String(name || '').trim();
    var p = String(parent || '').trim();
    if (!nm) return { ok: false, code: 'name' };
    if (!ACCOUNTS.some(function (a) { return a.code === p && a.type === 'expense'; })) return { ok: false, code: 'parent' };
    var subs = subAccounts().slice();
    var used = subs.filter(function (s) { return s.parent === p; }).map(function (s) { return Number(String(s.code).slice(4)) || 0; });
    var nextNo = 1;
    while (used.indexOf(nextNo) >= 0) nextNo++;
    if (nextNo > 99) return { ok: false, code: 'full' };
    var code = p + ('0' + nextNo).slice(-2);
    subs.push({ code: code, name: nm, parent: p });
    S.settings.subAccounts = subs;
    if (!save(['settings'])) return { ok: false, code: 'save' };
    return { ok: true, code2: code, name: nm };
  }
  function delSubAccount(code) {
    var subs = subAccounts().filter(function (s) { return s.code !== code; });
    S.settings.subAccounts = subs;
    save(['settings']);
    return true;
  }
  function accountType(code) {
    for (var i = 0; i < ACCOUNTS.length; i++) if (ACCOUNTS[i].code === code) return ACCOUNTS[i].type;
    return 'expense';
  }
  function moneyAccount(method) {
    if (method === 'cash' || !method) return '1000';
    if (method === 'bank' || method === 'card') return '1010';
    return '1020';
  }
  function r2(v) { return Math.round(num(v) * 100) / 100; }
  /* ---------- حساب القروش ----------
     كل رقم مالي بيتحسب بقروش صحيحة: السعر بيتحول قروش، والكمية بتتحول ألف،
     والضرب والقسمة على أعداد صحيحة. الجمع بيحصل في قروش، والتحويل لجنيه آخر خطوة. */
  function pi(v) { return Math.round(num(v) * 100); }
  function fromPi(p) { return Math.round(num(p)) / 100; }
  function linePi(price, qty, ownDiscPi) {
    var pp = Math.round(num(price) * 100), q = Math.round(num(qty) * 1000);
    return Math.max(0, Math.round(pp * q / 1000) - Math.round(num(ownDiscPi) || 0));
  }

  /* ---------- التدقيق: كل قيد يتحسب تاني من المستند ويقارن بالدفتر ---------- */
  function auditAll() {
    var F = [], checks = [];
    var sales = S.sales || [], rets = S.returns || [], led = S.ledger || [];
    var byRef = Object.create(null);
    led.forEach(function (e) { if (e && e.ref) (byRef[e.ref] = byRef[e.ref] || []).push(e); });
    function add(o) { o.expected = r2(o.expected); o.found = r2(o.found); o.diff = r2(o.found - o.expected); F.push(o); }
    var cSales = 0, cLines = 0;

    sales.forEach(function (s) {
      if (s.voided) return;
      cSales++;
      var lines = s.lines || [], sumLine = 0, sumTax = 0, rows = byRef[s.no] || [];
      /* البنود بتتجمّع على الصنف: الصنف الواحد ممكن يتكرر في أكتر من بند،
         والقيود بتتكتب على الصنف، فالمقارنة لازم تبقى على مجموعه */
      var groups = new Map();
      lines.forEach(function (l, i) {
        cLines++;
        var own = Array.isArray(s.lineOwnDisc) ? pi(s.lineOwnDisc[i]) : 0;
        var exp = linePi(l.price, l.qty, own);
        sumLine += exp; sumTax += pi(l.tax);
        var g = groups.get(l.productId) || { exp: 0, at: [], name: l.name };
        g.exp += exp; g.at.push(i + 1);
        groups.set(l.productId, g);
      });
      groups.forEach(function (g, pid) {
        var post = rows.filter(function (e) { return e.type === 'sale' && e.productId === pid; });
        if (!post.length) return;
        var found = 0; post.forEach(function (e) { found += pi(e.amount); });
        if (found !== g.exp) add({ doc: 'فاتورة', no: s.no, id: s.id,
          line: (g.at.length > 1 ? 'بنود ' + g.at.join(' + ') : 'بند ' + g.at[0]) + ' · ' + g.name,
          what: 'قيمة البند = الكمية × السعر − الخصم', expected: fromPi(g.exp), found: fromPi(found), route: '#/invoice/' + s.id });
      });
      if (sumLine !== pi(s.sub)) add({ doc: 'فاتورة', no: s.no, id: s.id, line: 'مجموع البنود', what: 'الصافي قبل الخصم',
        expected: fromPi(sumLine), found: fromPi(pi(s.sub)), route: '#/invoice/' + s.id });
      var net = pi(s.sub) - pi(s.disc) + pi(s.tax);
      if (net !== pi(s.total)) add({ doc: 'فاتورة', no: s.no, id: s.id, line: 'إجمالي الفاتورة', what: 'الصافي − الخصم + الضريبة',
        expected: fromPi(net), found: fromPi(pi(s.total)), route: '#/invoice/' + s.id });
      var split = pi(salePaid(s)) + pi(saleCredit(s));
      if (split !== pi(s.total)) add({ doc: 'فاتورة', no: s.no, id: s.id, line: 'المدفوع + المتبقي', what: 'لازم يساوي الإجمالي',
        expected: fromPi(pi(s.total)), found: fromPi(split), route: '#/invoice/' + s.id });
      if (sumTax !== pi(s.tax)) add({ doc: 'فاتورة', no: s.no, id: s.id, line: 'الضريبة', what: 'مجموع ضريبة البنود',
        expected: fromPi(sumTax), found: fromPi(pi(s.tax)), route: '#/invoice/' + s.id });
      var saleRows = rows.filter(function (e) { return e.type === 'sale'; });
      if (saleRows.length) {
        var pPaid = 0, pCred = 0;
        saleRows.forEach(function (e) { pPaid += pi(e.paidAmt); pCred += pi(e.creditAmt); });
        if (pPaid + pCred !== pi(s.total)) add({ doc: 'فاتورة', no: s.no, id: s.id, line: 'قيود الفاتورة', what: 'مدفوع + متبقي في الدفتر',
          expected: fromPi(pi(s.total)), found: fromPi(pPaid + pCred), route: '#/invoice/' + s.id });
      }
    });

    var cRets = 0;
    rets.forEach(function (r) {
      if (r.voided) return;
      cRets++;
      var sum = 0;
      (r.lines || []).forEach(function (l) { sum += pi(l.total); });
      if (sum !== pi(r.total)) add({ doc: 'مرتجع', no: r.no, id: r.id, line: 'إجمالي المرتجع', what: 'مجموع بنود المرتجع',
        expected: fromPi(sum), found: fromPi(pi(r.total)), route: '#/ret/' + r.id });
      var sale = sales.filter(function (x) { return x.id === r.saleId; })[0];
      if (sale) {
        if (pi(r.total) > pi(sale.total)) add({ doc: 'مرتجع', no: r.no, id: r.id, line: 'إجمالي المرتجع', what: 'أكبر من إجمالي الفاتورة',
          expected: fromPi(pi(sale.total)), found: fromPi(pi(r.total)), route: '#/ret/' + r.id });
        (r.lines || []).forEach(function (l, i) {
          var sold = 0;
          (sale.lines || []).forEach(function (x) { if (x.productId === l.productId) sold += num(x.qty); });
          var retd = returnedQty(sale.id, l.productId);
          if (Math.round(retd * 1000) > Math.round(sold * 1000)) add({ doc: 'مرتجع', no: r.no, id: r.id,
            line: 'بند ' + (i + 1) + ' · ' + l.name, what: 'الكمية المرتجعة أكبر من المبيعة',
            expected: Math.round(sold * 1000) / 1000, found: Math.round(retd * 1000) / 1000, route: '#/ret/' + r.id });
        });
      }
      var rr = (byRef[r.no] || []).filter(function (e) { return e.type === 'return'; });
      if (rr.length) {
        var found2 = 0; rr.forEach(function (e) { found2 -= pi(e.amount); });
        if (found2 !== pi(r.total)) add({ doc: 'مرتجع', no: r.no, id: r.id, line: 'قيود المرتجع', what: 'قيمة المرتجع في الدفتر',
          expected: fromPi(pi(r.total)), found: fromPi(found2), route: '#/ret/' + r.id });
      }
    });

    var cStock = 0;
    (S.products || []).forEach(function (p) {
      cStock++;
      var fromDocs = num(p.openQty);
      sales.forEach(function (s) { if (s.voided) return; (s.lines || []).forEach(function (l) { if (l.productId === p.id) fromDocs -= num(l.qty); }); });
      rets.forEach(function (r) { if (r.voided) return; (r.lines || []).forEach(function (l) { if (l.productId === p.id) fromDocs += num(l.qty); }); });
      (S.purchases || []).forEach(function (pu) { if (pu.voided) return; (pu.lines || []).forEach(function (l) { if (l.productId === p.id) fromDocs += num(l.qty); }); });
      (S.purchaseReturns || []).forEach(function (pr) { (pr.lines || []).forEach(function (l) { if (l.productId === p.id) fromDocs -= num(l.qty); }); });
      led.forEach(function (e) { if (e.productId === p.id && (e.type === 'adjust' || e.type === 'opening_stock' || e.type === 'opening' || e.type === 'damage')) fromDocs += num(e.qty); });
      var ledgerQty = qtyOf(p);
      if (Math.round(fromDocs * 1000) !== Math.round(ledgerQty * 1000)) add({ doc: 'مخزون', no: p.barcode || '—', id: p.id,
        line: p.name, what: 'الرصيد: المستندات مقابل الدفتر',
        expected: Math.round(fromDocs * 1000) / 1000, found: ledgerQty, route: '#/product/' + p.id });
    });

    var jr = journal(), dr = 0, cr = 0;
    jr.forEach(function (r) { dr += pi(r.debit); cr += pi(r.credit); });
    if (dr !== cr) add({ doc: 'دفتر اليومية', no: '—', line: 'المدين والدائن', what: 'المدين لازم يساوي الدائن',
      expected: fromPi(dr), found: fromPi(cr), route: '#/ledger' });

    checks.push({ name: 'قيمة البند = الكمية × السعر − الخصم', n: cLines, unit: 'بند' });
    checks.push({ name: 'إجمالي الفاتورة = مجموع بنودها + ضريبتها', n: cSales, unit: 'فاتورة' });
    checks.push({ name: 'المدفوع + المتبقي = الإجمالي', n: cSales, unit: 'فاتورة' });
    checks.push({ name: 'المرتجع مش أكبر من الفاتورة ولا من الكمية المبيعة', n: cRets, unit: 'مرتجع' });
    checks.push({ name: 'المخزون: المستندات = الدفتر', n: cStock, unit: 'صنف' });
    checks.push({ name: 'دفتر اليومية: المدين = الدائن', n: jr.length, unit: 'قيد' });
    return { ok: F.length === 0, findings: F, checks: checks,
      docs: { sales: cSales, lines: cLines, returns: cRets, products: cStock, journal: jr.length } };
  }

  /* ---------- الصيانة: نفس فحص التدقيق + إصلاح بمستند ----------
     قاعدة ثابتة: مفيش إصلاح بيتنفذ قبل نسخة احتياطية، ومفيش حاجة بتتمسح
     من غير ما المستخدم يشوف «هصلح كذا» ويوافق. اللي مينفعش يتصلح بأمان بيتقال. */
  function replaceBook(entries, field, next, prev) {
    var key = K[field];
    if (!chunks.has(field)) { entries.push([key, next]); return; }
    var n = Math.ceil(next.length / CHUNK);
    for (var i = 0; i < n; i++) entries.push([chunkName(key, i), next.slice(i * CHUNK, (i + 1) * CHUNK)]);
    entries.push([key + '.meta', { n: n, len: next.length }]);
  }
  function digitsOf(v) { return String(v == null ? '' : v).replace(/[^\d]/g, ''); }
  function badNumber(v) {
    if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return 'text';
    if (typeof v === 'number' && Math.abs(v * 100 - Math.round(v * 100)) > 1e-9) return 'precision';
    return '';
  }
  function maintScan() {
    var F = [], prodById = Object.create(null), custById = Object.create(null);
    (S.products || []).forEach(function (p) { prodById[p.id] = p; });
    (S.customers || []).forEach(function (c) { custById[c.id] = c; });
    var add = function (o) { F.push(o); };

    /* 1) كمية مخزنة مختلفة عن حركة الصنف */
    (S.products || []).forEach(function (p) {
      if (p.qty === null || p.qty === undefined || p.qty === '') return;
      var moved = Math.round(qtyOf(p) * 1000) / 1000, stored = Math.round(num(p.qty) * 1000) / 1000;
      if (stored !== moved) add({ id: 'stock:' + p.id, kind: 'stock', doc: 'مخزون', no: p.barcode || '—',
        line: p.name, what: 'الكمية المخزنة مش مطابقة لحركة الصنف', expected: moved, found: stored,
        fixLabel: 'أرجع الرصيد من الحركة', fix: { t: 'stock', pid: p.id }, route: '#/product/' + p.id });
    });

    /* 2) مستند بيشاور على عميل أو صنف مش موجود */
    (S.sales || []).forEach(function (s) {
      if (s.voided) return;
      if (s.customerId && !custById[s.customerId]) {
        var byName = (S.customers || []).filter(function (c) { return c.name === s.customer; })[0];
        add({ id: 'cust:' + s.id, kind: 'orphan', doc: 'فاتورة', no: s.no, line: 'العميل: ' + (s.customer || '—'),
          what: 'الفاتورة بتشاور على عميل مش موجود', expected: byName ? byName.name : 'بدون عميل', found: s.customerId,
          fixLabel: byName ? 'اربطها بالعميل اللي بنفس الاسم' : 'شيل الربط بالعميل المحذوف',
          fix: { t: 'relink', sid: s.id, cid: byName ? byName.id : '' }, route: '#/invoice/' + s.id });
      }
      (s.lines || []).forEach(function (l, i) {
        if (l.productId && !prodById[l.productId]) add({ id: 'prod:' + s.id + ':' + i, kind: 'orphan', doc: 'فاتورة', no: s.no,
          line: 'بند ' + (i + 1) + ' · ' + l.name, what: 'البند بيشاور على صنف اتحذف', expected: 'صنف موجود', found: l.productId,
          fixLabel: '', fix: null, why: 'محتاج قرار: الصنف اتمسح من الكتالوج', route: '#/invoice/' + s.id });
      });
    });
    (S.returns || []).forEach(function (r) {
      if (r.voided) return;
      var sale = (S.sales || []).filter(function (x) { return x.id === r.saleId; })[0];
      if (!sale) add({ id: 'ret:' + r.id, kind: 'orphan', doc: 'مرتجع', no: r.no, line: 'فاتورة ' + (r.saleNo || '—'),
        what: 'المرتجع مالوش فاتورة موجودة', expected: 'فاتورة', found: r.saleId || '—',
        fixLabel: 'ألغي المرتجع', fix: { t: 'voidret', rid: r.id }, route: '#/ret/' + r.id });
      else if (pi(r.total) > pi(sale.total)) add({ id: 'retbig:' + r.id, kind: 'orphan', doc: 'مرتجع', no: r.no,
        line: 'فاتورة ' + sale.no, what: 'المرتجع أكبر من الفاتورة', expected: fromPi(pi(sale.total)), found: r.total,
        fixLabel: '', fix: null, why: 'محتاج قرار: مبلغ المرتجع أكبر من الفاتورة نفسها', route: '#/ret/' + r.id });
    });

    /* 3) تكرار: عميل بنفس التليفون، صنف بنفس الباركود */
    var byPhone = Object.create(null);
    (S.customers || []).forEach(function (c) {
      var d = digitsOf(c.phone); if (d.length < 7) return;
      (byPhone[d] = byPhone[d] || []).push(c);
    });
    Object.keys(byPhone).forEach(function (d) {
      var list = byPhone[d]; if (list.length < 2) return;
      var keep = list.slice().sort(function (a, b) { return num(a.createdAt) - num(b.createdAt); })[0];
      list.forEach(function (c) {
        if (c.id === keep.id) return;
        add({ id: 'dupcust:' + c.id, kind: 'dup', doc: 'عميل', no: d, line: c.name + ' — نفس تليفون ' + keep.name,
          what: 'عميل متكرر', expected: keep.name, found: c.name,
          fixLabel: 'ادمج في ' + keep.name, fix: { t: 'mergecust', dup: c.id, keep: keep.id }, route: '#/customers' });
      });
    });
    var byCode = Object.create(null);
    (S.products || []).forEach(function (p) {
      var b = String(p.barcode || '').trim(); if (!b) return;
      (byCode[b] = byCode[b] || []).push(p);
    });
    Object.keys(byCode).forEach(function (b) {
      var list = byCode[b]; if (list.length < 2) return;
      var keep = list.slice().sort(function (a, b2) { return num(a.createdAt) - num(b2.createdAt); })[0];
      list.forEach(function (p) {
        if (p.id === keep.id) return;
        add({ id: 'dupprod:' + p.id, kind: 'dup', doc: 'صنف', no: b, line: p.name + ' — نفس باركود ' + keep.name,
          what: 'صنفين بنفس الباركود', expected: keep.name, found: p.name,
          fixLabel: 'شيل الباركود من ' + p.name, fix: { t: 'clearcode', pid: p.id }, route: '#/product/' + p.id });
      });
    });

    /* 4) دفعة متسجلة مرتين */
    var vs = (S.vouchers || []).filter(function (v) { return !v.voided && v.kind === 'in'; })
      .slice().sort(function (a, b) { return num(a.ts) - num(b.ts); });
    for (var i = 0; i < vs.length; i++) {
      for (var j = i + 1; j < vs.length; j++) {
        if (Math.abs(num(vs[j].ts) - num(vs[i].ts)) > 60000) break;
        if (vs[i].customerId && vs[i].customerId === vs[j].customerId && pi(vs[i].amount) === pi(vs[j].amount)) {
          add({ id: 'duppay:' + vs[j].id, kind: 'doublepay', doc: 'مقبوضات', no: vs[j].no,
            line: (vs[j].party || '') + ' · ' + fromPi(pi(vs[j].amount)) + ' ج.م',
            what: 'دفعة متسجلة مرتين في نفس الدقيقة', expected: 'دفعة واحدة', found: 'دفعتين',
            fixLabel: 'ألغي التانية (' + vs[j].no + ')', fix: { t: 'voidvoucher', vid: vs[j].id }, route: '#/vouchers' });
        }
      }
    }

    /* 5) أرقام محفوظة كنص أو بأكتر من قرش */
    var FNAME = { sub: 'الصافي قبل الخصم', disc: 'الخصم', tax: 'الضريبة', total: 'الإجمالي', paid: 'المدفوع', amount: 'المبلغ' };
    var moneyFields = [['sales', ['sub', 'disc', 'tax', 'total', 'paid']], ['returns', ['sub', 'disc', 'tax', 'total', 'paid']],
      ['vouchers', ['amount']], ['expenses', ['amount']]];
    moneyFields.forEach(function (pair) {
      (S[pair[0]] || []).forEach(function (d) {
        if (d.voided) return;
        pair[1].forEach(function (f) {
          if (d[f] === undefined || d[f] === null || d[f] === '') return;
          var bad = badNumber(d[f]);
          if (!bad) return;
          add({ id: 'num:' + pair[0] + ':' + d.id + ':' + f, kind: 'number', doc: pair[0] === 'sales' ? 'فاتورة' : pair[0] === 'returns' ? 'مرتجع' : pair[0] === 'vouchers' ? 'سند' : 'مصروف',
            no: d.no || d.id, line: FNAME[f] || f, what: bad === 'text' ? 'الرقم محفوظ كنص مش رقم' : 'الرقم محفوظ بأكتر من قرش',
            expected: r2(d[f]), found: d[f],
            fixLabel: 'خليه رقم بالقروش', fix: { t: 'num', field: pair[0], did: d.id, f: f }, route: '#' });
        });
      });
    });

    /* 6) قاعدة البيانات نفسها */
    var size = 0;
    try { for (var q = 0; q < localStorage.length; q++) { var kk = localStorage.key(q); if (kk) size += (kk.length + String(localStorage.getItem(kk) || '').length); } } catch (e) { }
    return { findings: F, bytes: size };
  }

  function maintApply(ids) {
    var all = maintScan().findings, picked = all.filter(function (f) { return ids.indexOf(f.id) >= 0 && f.fix; });
    if (!picked.length) return Promise.resolve({ fixed: 0, failed: [] });
    /* نسخة احتياطية قبل أي إصلاح، وبلا كلمة سر مفيش إصلاح */
    return snapshotNow('pre-fix').then(function () {
      var sales = (S.sales || []).map(function (x) { return x; }), returns = (S.returns || []).map(function (x) { return x; }),
        customers = (S.customers || []).map(function (x) { return x; }), products = (S.products || []).map(function (x) { return x; }),
        vouchers = (S.vouchers || []).map(function (x) { return x; }), expenses = (S.expenses || []).map(function (x) { return x; });
      var touched = {}, done = [];
      picked.forEach(function (f) {
        var x = f.fix;
        if (x.t === 'stock') {
          products = products.map(function (p) { return p.id === x.pid ? Object.assign({}, p, { qty: Math.round(qtyOf(p) * 1000) / 1000 }) : p; });
          touched.products = 1; done.push(f);
        } else if (x.t === 'relink') {
          sales = sales.map(function (s) { return s.id === x.sid ? Object.assign({}, s, { customerId: x.cid }) : s; });
          touched.sales = 1; done.push(f);
        } else if (x.t === 'mergecust') {
          sales = sales.map(function (s) { return s.customerId === x.dup ? Object.assign({}, s, { customerId: x.keep }) : s; });
          returns = returns.map(function (r) { return r.customerId === x.dup ? Object.assign({}, r, { customerId: x.keep }) : r; });
          vouchers = vouchers.map(function (v) { return v.customerId === x.dup ? Object.assign({}, v, { customerId: x.keep }) : v; });
          customers = customers.filter(function (c) { return c.id !== x.dup; });
          touched.sales = touched.returns = touched.vouchers = touched.customers = 1; done.push(f);
        } else if (x.t === 'clearcode') {
          products = products.map(function (p) { return p.id === x.pid ? Object.assign({}, p, { barcode: '' }) : p; });
          touched.products = 1; done.push(f);
        } else if (x.t === 'voidvoucher') {
          vouchers = vouchers.map(function (v) { return v.id === x.vid ? Object.assign({}, v, { voided: true, voidedAt: Date.now() }) : v; });
          touched.vouchers = 1; done.push(f);
        } else if (x.t === 'voidret') {
          returns = returns.map(function (r) { return r.id === x.rid ? Object.assign({}, r, { voided: true, voidedAt: Date.now() }) : r; });
          touched.returns = 1; done.push(f);
        } else if (x.t === 'num') {
          var src = { sales: sales, returns: returns, vouchers: vouchers, expenses: expenses };
          src[x.field] = src[x.field].map(function (d) { return d.id === x.did ? Object.assign({}, d, (function () { var o = {}; o[x.f] = r2(d[x.f]); return o; })()) : d; });
          sales = src.sales; returns = src.returns; vouchers = src.vouchers; expenses = src.expenses;
          touched[x.field] = 1; done.push(f);
        }
      });
      var entries = [];
      if (touched.products) replaceBook(entries, 'products', products, S.products);
      if (touched.sales) replaceBook(entries, 'sales', sales, S.sales);
      if (touched.returns) replaceBook(entries, 'returns', returns, S.returns);
      if (touched.customers) replaceBook(entries, 'customers', customers, S.customers);
      if (touched.vouchers) replaceBook(entries, 'vouchers', vouchers, S.vouchers);
      if (touched.expenses) replaceBook(entries, 'expenses', expenses, S.expenses);
      if (!entries.length) return { fixed: 0, failed: picked.length };
      return bookTxn(entries, function () {
        S.products = products; S.sales = sales; S.returns = returns; S.customers = customers;
        S.vouchers = vouchers; S.expenses = expenses; productMap = null; productDirty = false;
        return { fixed: done.length, failed: picked.length - done.length };
      }, 'الإصلاح ما اتحفظش. البيانات زي ما هي.').then(function (r) { return r || { fixed: 0, failed: picked.length }; });
    }).catch(function (e) { return { fixed: 0, failed: picked.length, needPass: (e && e.code === 'snapshot') }; });
  }

  /* ---------- الأصناف بطيئة الحركة ----------
     الصنف اللي مااتحركش في الفترة، ولسه في المخزن، والفلوس المحبوسة فيه.
     الترتيب بالفلوس مش بالعدد: صنف واحد فيه ١٠ آلاف أهم من عشرة فيهم ٢٠٠. */
  function slowMoving(days) {
    var d0 = num(days) > 0 ? Math.round(num(days)) : 90;
    var cut = new Date(todayISO() + 'T00:00:00');
    cut.setDate(cut.getDate() - d0);
    var cutISO = todayISO(cut);
    var last = Object.create(null);
    (S.ledger || []).forEach(function (e) {
      if (e.type !== 'sale' || !e.productId) return;
      if (!last[e.productId] || e.date > last[e.productId]) last[e.productId] = e.date;
    });
    var now = new Date(todayISO() + 'T00:00:00').getTime();
    var rows = [];
    (S.products || []).forEach(function (p) {
      if (p.hidden) return;
      var qty = qtyOf(p);
      if (qty <= 0) return;
      var l = last[p.id] || '';
      if (l && l >= cutISO) return;
      var daysSince = null;
      if (l) daysSince = Math.round((now - new Date(l + 'T00:00:00').getTime()) / 86400000);
      else if (p.createdAt) {
        var addDays = Math.round((now - num(p.createdAt)) / 86400000);
        if (addDays < d0) return;
        daysSince = addDays;
      }
      rows.push({ id: p.id, name: p.name, unit: p.unit || 'قطعة', qty: qty,
        cost: num(p.cost), price: num(p.price), tied: linePi(p.cost, qty, 0),
        last: l, days: daysSince, never: !l });
    });
    rows.sort(function (a, b) { return b.tied - a.tied || b.qty - a.qty; });
    var total = 0; rows.forEach(function (r) { total += r.tied; });
    return { days: d0, cutoff: cutISO, rows: rows, total: fromPi(total), count: rows.length };
  }

  /* ---------- مقارنة بالمبيعات والمشتريات: السنة الحالية مقابل اللي فاتت ----------
     شهر بشهر. مسحة واحدة على الدفتر والفواتير بتجمع كل شهر في السنة الحالية
     واللي فاتت، مش استعلامين لكل سطر.
     ولو مفيش بيانات للسنة اللي فاتت في شهر، بنقول كده وبنسيب النسبة فاضية —
     مفيش «انخفاض ١٠٠٪» على شهر مالوش أصل. */
  var CMP_MONTHS = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];
  function cmpRows(kind, year) {
    var y = num(year) || new Date().getFullYear();
    var field = kind === 'purch' ? 'purch' : 'sales';
    var bucket = Object.create(null), grossByRef = Object.create(null);
    function slot(k) { return bucket[k] || (bucket[k] = { sales: 0, purch: 0 }); }
    function keyOf(d) { return String(d || '').slice(0, 7); }
    (S.ledger || []).forEach(function (e) {
      if (!e.date) return;
      if (e.type === 'sale') { if (e.ref) grossByRef[e.ref] = (grossByRef[e.ref] || 0) + pi(e.amount); }
      else if (e.type === 'purchase' || e.type === 'purchase_return') slot(keyOf(e.date)).purch += pi(e.amount);
    });
    (S.sales || []).forEach(function (s) {
      if (s.voided || !s.date) return;
      var gross = grossByRef[s.no] !== undefined ? grossByRef[s.no] : pi(s.sub);
      slot(keyOf(s.date)).sales += gross;
    });
    function get(yy, mm) { return bucket[yy + '-' + pad(mm)] || { sales: 0, purch: 0 }; }
    var out = [], totCur = 0, totPrev = 0, prevMonths = 0;
    for (var m = 1; m <= 12; m++) {
      var a = Math.round(get(y, m)[field]), b = Math.round(get(y - 1, m)[field]);  /* القيم أصلاً بالقروش */
      totCur += a; totPrev += b;
      if (b) prevMonths++;
      out.push({ label: CMP_MONTHS[m - 1], cur: fromPi(a), prev: fromPi(b), hasPrev: b !== 0,
        diff: fromPi(a - b), pct: b ? Math.round((a - b) / Math.abs(b) * 1000) / 10 : null });
    }
    /* الإجمالي على الفترات اللي فيها بيانات في السنتين، عشان ١٢ شهر مايتقارنوش بـ٤ */
    var sharedCur = 0, sharedPrev = 0, sharedN = 0;
    out.forEach(function (r) { if (r.hasPrev) { sharedCur += pi(r.cur); sharedPrev += pi(r.prev); sharedN++; } });
    return { year: y, prevYear: y - 1, kind: field, rows: out,
      total: { cur: fromPi(totCur), prev: fromPi(totPrev), diff: fromPi(totCur - totPrev),
        hasPrev: totPrev !== 0, pct: totPrev ? Math.round((totCur - totPrev) / Math.abs(totPrev) * 1000) / 10 : null },
      shared: { cur: fromPi(sharedCur), prev: fromPi(sharedPrev), diff: fromPi(sharedCur - sharedPrev), n: sharedN,
        pct: sharedPrev ? Math.round((sharedCur - sharedPrev) / Math.abs(sharedPrev) * 1000) / 10 : null },
      complete: sharedN === out.length, prevMonths: prevMonths, months: CMP_MONTHS };
  }

  function journal() {
    if (CACHE.journal && CACHE.journalVer === CACHE.ver) return CACHE.journal;
    var rows = [];
    function post(date,doc,ref,code,debit,credit,memo,openingStock,openingRow){
      var d = r2(debit), c = r2(credit);
      if (!d && !c) return;
      rows.push({ date: date, doc: doc, ref: ref, code: code, debit: d, credit: c, memo:memo||'',openingStock:openingStock===true,opening:openingRow===true});
    }
    function costOfLine(l) { return r2(num(l.cost) * num(l.qty)); }

    /* one pass over the ledger builds the per-document totals, so the journal does
       not rescan the whole book once per invoice */
    var grossByRef = {};
    S.ledger.forEach(function (e) {
      if (e.type !== 'sale' || !e.ref) return;
      grossByRef[e.ref] = (grossByRef[e.ref] || 0) + num(e.amount);
    });
    S.sales.forEach(function (sale) {
      if (sale.voided) return;
      var paid = salePaid(sale), credit = saleCredit(sale);
      var gross = r2(grossByRef[sale.no] || 0);
      if (!gross) gross = r2(num(sale.sub));
      var disc = r2(num(sale.disc));
      var tax = r2(num(sale.tax));
      if (paid) post(sale.date, 'sale', sale.no, moneyAccount(sale.payment), paid, 0, 'تحصيل ' + (sale.customer || 'نقدي'));
      if (credit) post(sale.date, 'sale', sale.no, '1100', credit, 0, 'آجل ' + (sale.customer || ''));
      post(sale.date, 'sale', sale.no, '4000', 0, gross, 'مبيعات');
      if (disc) post(sale.date, 'sale', sale.no, '4100', disc, 0, 'خصم على الفاتورة');
      if (tax) post(sale.date, 'sale', sale.no, '2100', 0, tax, 'ضريبة');
      var cogs = 0;
      (sale.lines || []).forEach(function (l) { cogs += costOfLine(l); });
      cogs = r2(cogs);
      if (cogs) { post(sale.date, 'sale', sale.no, '5000', cogs, 0, 'تكلفة المبيعات'); post(sale.date, 'sale', sale.no, '1200', 0, cogs, 'صرف مخزون'); }
    });

    S.returns.forEach(function (ret) {
      if (ret.voided) return;
      var sale = null;
      for (var i = 0; i < S.sales.length; i++) if (S.sales[i].id === ret.saleId) sale = S.sales[i];
      var method = sale ? sale.payment : 'cash';
      var ratio = sale && num(sale.total) ? salePaid(sale) / num(sale.total) : 0;
      var paidPart=ret.paid!=null?r2(ret.paid):r2(num(ret.total)*ratio),creditPart=ret.credit!=null?r2(ret.credit):r2(num(ret.total)-paidPart);
      if (paidPart) post(ret.date, 'return', ret.no, moneyAccount(method), 0, paidPart, 'رد نقدي');
      if (creditPart) post(ret.date, 'return', ret.no, '1100', 0, creditPart, 'رد من الحساب');
      var taxBack=r2(ret.tax);
      post(ret.date,'return',ret.no,'4100',r2(num(ret.total)-taxBack),0,'مرتجع مبيعات');
      if(taxBack)post(ret.date,'return',ret.no,'2100',taxBack,0,'ضريبة مرتجع');
      var c = 0;
      (ret.lines || []).forEach(function (l) { c += costOfLine(l); });
      c = r2(c);
      if (c) { post(ret.date, 'return', ret.no, '1200', c, 0, 'مرتجع للمخزن'); post(ret.date, 'return', ret.no, '5000', 0, c, 'عكس تكلفة'); }
    });

    S.purchases.forEach(function (pur) {
      if (pur.voided) return;
      var total = r2(num(pur.total));
      var tax = r2(num(pur.tax));
      var net = r2(total - tax);
      if (total) {
        var paidP = Math.min(Math.max(r2(num(pur.paid)), 0), total), creditP = r2(total - paidP);
        var cashP = (pur.payment === 'bank' || pur.payment === 'card') ? '1010' : '1000';
        if (net) post(pur.date, 'purchase', pur.no, '1200', net, 0, 'بضاعة');
        if (tax) post(pur.date, 'purchase', pur.no, '2100', tax, 0, 'ضريبة مدخلات');
        if (paidP > 0) post(pur.date, 'purchase', pur.no, cashP, 0, paidP, 'دفع للمورد');
        if (creditP > 0) post(pur.date, 'purchase', pur.no, '2000', 0, creditP, pur.supplier || 'مورد');
      }
    });
    S.purchaseReturns.forEach(function (pr) {
      var total = r2(num(pr.total));
      var tax = r2(num(pr.tax));
      var net = r2(total - tax);
      if (total) post(pr.date, 'purchase_return', pr.no, '2000', total, 0, 'مرتجع للمورد');
      if (net) post(pr.date, 'purchase_return', pr.no, '1200', 0, net, 'خروج بضاعة');
      if (tax) post(pr.date, 'purchase_return', pr.no, '2100', 0, tax, 'ضريبة مرتجع مشتريات');
    });
    S.expenses.forEach(function (e) {
      var amt = r2(num(e.amount));
      if (amt) {
        var etax = r2(num(e.tax)), enet = etax ? r2(amt - etax) : amt;
        post(e.date, 'expense', e.cat, e.account && parentCode(e.account) ? e.account : '6000', enet, 0, e.cat);
        if (etax) post(e.date, 'expense', e.cat, '2100', etax, 0, 'ضريبة مدخلات على ' + e.cat);
        post(e.date, 'expense', e.cat, moneyAccount(e.method), 0, amt, e.method === 'bank' ? 'دفع من البنك' : e.method === 'wallet' ? 'دفع من المحفظة' : 'دفع نقدي');
      }
    });
    S.vouchers.forEach(function (v) {
      if (v.voided) return;
      var amt = r2(num(v.amount));
      if (!amt) return;
      var acc = moneyAccount(v.payment);
      if (v.kind === 'in') {
        post(v.date, 'voucher_in', v.no, acc, amt, 0, v.party || '');
        post(v.date, 'voucher_in', v.no, '1100', 0, amt, 'تحصيل من عميل');
      } else {
        post(v.date, 'voucher_out', v.no, '2000', amt, 0, v.party || '');
        post(v.date, 'voucher_out', v.no, acc, 0, amt, 'دفع لمورد');
      }
    });
    S.advances.forEach(function (a) {
      if (a.voided) return;
      var amt = r2(num(a.amount));
      if (!amt) return;
      post(a.date, 'advance', a.id, '1150', amt, 0, a.name || 'سلفة');
      post(a.date, 'advance', a.id, moneyAccount(a.payment), 0, amt, 'صرف سلفة');
    });
    S.payroll.forEach(function (pr) {
      if (pr.voided) return;
      var expense = r2(num(pr.base) + num(pr.additions) - num(pr.deductions));
      if (expense) post(pr.date, 'payroll', pr.no, '6100', expense, 0, pr.name || 'راتب');
      if (num(pr.advanceRecovered)) post(pr.date, 'payroll', pr.no, '1150', 0, r2(num(pr.advanceRecovered)), 'خصم سلفة');
      if (pr.paid) post(pr.date, 'payroll', pr.no, moneyAccount(pr.payment), 0, r2(num(pr.net)), 'راتب مدفوع');
      else post(pr.date, 'payroll', pr.no, '2200', 0, r2(num(pr.net)), 'راتب مستحق');
    });
    S.ledger.forEach(function (e) {
      if (e.type === 'damage') {
        var p1 = productById(e.productId);
        var c1 = r2(Math.abs(num(e.qty)) * num(p1 ? p1.cost : 0));
        if (c1) { post(e.date, 'damage', e.ref, '7000', c1, 0, e.name || ''); post(e.date, 'damage', e.ref, '1200', 0, c1, 'تالف'); }
      } else if(e.type==='adjust'||e.type==='opening_stock'){
        var p2=productById(e.productId), memo=String(e.memo||'');
        var opening=e.type==='opening_stock'||memo.indexOf('افتتاح')>=0;
        var c2=e.type==='opening_stock'?r2(num(e.amount)):r2(num(e.qty)*num(p2?p2.cost:0));
        var against=opening?'3000':'7100', kind=e.type==='opening_stock'?'opening':'adjust';
        // Use exactly the legacy recognition, value, round and date for legacy rows.
        if(c2>0){post(e.date,kind,e.ref,'1200',c2,0,memo||'تسوية',opening);post(e.date,kind,e.ref,against,0,c2,memo||'تسوية',opening);}
        else if(c2<0){post(e.date,kind,e.ref,against,-c2,0,memo||'تسوية',opening);post(e.date,kind,e.ref,'1200',0,-c2,memo||'تسوية',opening);}
      } else if(e.type==='opening'){
        /* قيود الافتتاحية اللي بيكتبها الإقفال السنوي: كل سطر بيحمل حسابه ومبلغه،
           والمجموع متوازن وقت الكتابة. قبل كده السطور دي كانت بتتجاهل تماماً. */
        var od=r2(num(e.debit)), oc=r2(num(e.credit));
        if(!od&&!oc&&num(e.amount)){ if(num(e.amount)>0)od=r2(num(e.amount)); else oc=r2(-num(e.amount)); }
        if(od||oc) post(e.date,'opening',e.ref||'OPEN',e.code,od,oc,e.memo||'رصيد افتتاحي',false,true);
      }
    });
    /* stock that existed before the app was used is opening capital */
    var openDate = '';
    S.ledger.forEach(function (e) { if (!openDate || e.date < openDate) openDate = e.date; });
    S.sales.forEach(function (x) { if (!openDate || x.date < openDate) openDate = x.date; });
    openDate = openDate || todayISO();
    var openingValue = 0;
    S.products.forEach(function (p) {
      var q = num(p.openQty);
      if (q > 0) openingValue += q * num(p.cost);
    });
    openingValue = r2(openingValue);
    if (openingValue) {
      post(openDate, 'opening', 'OPEN', '1200',openingValue,0,'مخزون أول المدة',true);
      post(openDate, 'opening', 'OPEN', '3000',0,openingValue,'رأس المال',true);
    }
    CACHE.journal = rows; CACHE.journalVer = CACHE.ver;
    return rows;
  }

  function journalDisplay(from,to){
    var normal=[], group=null;
    journal().forEach(function(row){
      if((from&&row.date<from)||(to&&row.date>to))return;
      if(!row.openingStock&&!row.opening){normal.push(row);return;}
      if(!group)group=row.opening
        ?{doc:'opening_display',ref:'قيود افتتاحية',memo:'ترحيل أرصدة السنة السابقة',date:row.date,through:row.date,debit:0,credit:0,accounts:Object.create(null),postings:0}
        :{doc:'opening_display',ref:'رصيد افتتاحي للمخزون',memo:'رصيد المخزون أول المدة مقابل رأس المال',date:row.date,through:row.date,debit:0,credit:0,accounts:Object.create(null),postings:0};
      if(row.date<group.date)group.date=row.date;if(row.date>group.through)group.through=row.date;
      var d=Math.round(row.debit*100),c=Math.round(row.credit*100),a=group.accounts[row.code]||{debit:0,credit:0};
      a.debit+=d;a.credit+=c;group.accounts[row.code]=a;group.debit+=d;group.credit+=c;group.postings++;
    });
    if(group){group.debit/=100;group.credit/=100;Object.keys(group.accounts).forEach(function(k){group.accounts[k].debit/=100;group.accounts[k].credit/=100;});normal.unshift(group);}
    return normal;
  }

  function journalByAccount(from, to) {
    var map = {};
    journal().forEach(function (j) {
      if (from && j.date < from) return;
      if (to && j.date > to) return;
      var m = map[j.code] || (map[j.code] = { code: j.code, name: accountName(j.code), type: accountType(j.code), debit: 0, credit: 0 });
      m.debit += j.debit; m.credit += j.credit;
    });
    return Object.keys(map).sort().map(function (k) {
      var m = map[k];
      m.debit = r2(m.debit); m.credit = r2(m.credit);
      m.balance = r2(m.debit - m.credit);
      return m;
    });
  }

  function trialBalance(from, to) {
    var rows = journalByAccount(from, to);
    var td = 0, tc = 0;
    rows.forEach(function (r) { td += r.debit; tc += r.credit; });
    td = r2(td); tc = r2(tc);
    return { rows: rows, debit: td, credit: tc, diff: r2(td - tc), balanced: Math.abs(td - tc) < 0.01 };
  }

  /* الخصومات والمرتجعات الاتنين بيقفلوا على 4100، والفرق بينهم في المستند نفسه:
     الخصم memo «خصم على الفاتورة» والمرتجع memo «مرتجع مبيعات». بنفصلهم من الدفتر
     نفسه مش من حساب تاني، عشان الأرقام تفضل من نفس المصدر. */
  function plSplit(from, to) {
    var disc = 0, ret = 0;
    journal().forEach(function (j) {
      if (from && j.date < from) return;
      if (to && j.date > to) return;
      if (j.code !== '4100') return;
      var net = r2(j.debit - j.credit);
      if (String(j.memo || '').indexOf('خصم') >= 0) disc += net; else ret += net;
    });
    return { discounts: r2(disc), returns: r2(ret) };
  }
  function incomeStatement(from, to) {
    var rows = journalByAccount(from, to), rev = 0, cogs = 0, exp = [], tax = 0;
    rows.forEach(function (r) {
      if (r.code === '4000') rev += r.credit - r.debit;
      else if (r.code === '5000') cogs += r.debit - r.credit;
      else if (r.type === 'expense' && r.code !== '5000') exp.push({ code: r.code, name: r.name, amount: r2(r.debit - r.credit) });
      else if (r.code === '2100') tax += r.credit - r.debit;
    });
    var sp = plSplit(from, to);
    var expenses = 0;
    exp.forEach(function (e) { expenses += e.amount; });
    var netSales = r2(rev - sp.discounts - sp.returns);
    var gross = r2(netSales - cogs);
    return { from: from, to: to, revenue: r2(rev), grossSales: r2(rev), discounts: sp.discounts, returns: sp.returns,
      netSales: netSales, cogs: r2(cogs), gross: gross, expenses: exp, expensesTotal: r2(expenses),
      tax: r2(tax), net: r2(gross - expenses) };
  }

  function balanceSheet(asOf) {
    var rows = journalByAccount('', asOf || '9999-12-31');
    var assets = [], liabilities = [], equity = [];
    var totA = 0, totL = 0, totE = 0;
    rows.forEach(function (r) {
      var bal = r.balance;
      if (r.type === 'asset') { var v = r2(bal); if (v) { assets.push({ code: r.code, name: r.name, amount: v }); totA += v; } }
      else if (r.type === 'liability') { var v2 = r2(-bal); if (v2) { liabilities.push({ code: r.code, name: r.name, amount: v2 }); totL += v2; } }
      else if (r.type === 'equity') { var v3 = r2(-bal); if (v3) { equity.push({ code: r.code, name: r.name, amount: v3 }); totE += v3; } }
    });
    /* every profit and loss account closes into retained earnings */
    var pl = 0;
    rows.forEach(function (r) {
      if (r.type === 'revenue') pl += -r.balance;
      else if (r.type === 'expense') pl += -r.balance;
    });
    pl = r2(pl);
    if (pl) {
      /* الأرباح المرحلة الجاية من الإقفال بتتضاف على سطر واحد، مش سطرين بنفس الكود */
      var ret = null;
      for (var i = 0; i < equity.length; i++) if (equity[i].code === '3100') ret = equity[i];
      if (ret) ret.amount = r2(ret.amount + pl);
      else equity.push({ code: '3100', name: 'أرباح الفترة المحتجزة', amount: pl });
    }
    totE = r2(totE + pl);
    totA = r2(totA); totL = r2(totL);
    var diff = r2(totA - (totL + totE));
    var stockAcc = 0;
    assets.forEach(function (a) { if (a.code === '1200') stockAcc = a.amount; });
    var byQty = r2(stockValue());
    return {
      asOf: asOf, assets: assets, liabilities: liabilities, equity: equity,
      totalAssets: totA, totalLiabilities: totL, totalEquity: totE,
      diff: diff, balanced: Math.abs(diff) < 0.01,
      stock: { account: stockAcc, byQty: byQty, drift: r2(stockAcc - byQty) }
    };
  }

  function cashFlow(from, to) {
    var rows = journalByAccount(from, to), inFlow = [], outFlow = [], net = 0;
    rows.forEach(function (r) {
      if (['1000', '1010', '1020'].indexOf(r.code) < 0) return;
      var v = r2(r.debit - r.credit);
      if (v > 0) inFlow.push({ code: r.code, name: r.name, amount: v });
      else if (v < 0) outFlow.push({ code: r.code, name: r.name, amount: r2(-v) });
      net += v;
    });
    return { from: from, to: to, inflow: inFlow, outflow: outFlow, net: r2(net) };
  }

  /* ---------- employees and payroll ---------- */
  function employeeById(id) {
    for (var i = 0; i < S.employees.length; i++) if (S.employees[i].id === id) return S.employees[i];
    return null;
  }
  function saveEmployee(e) {
    var emp = e.id ? employeeById(e.id) : null;
    if (!emp) { emp = { id: 'e' + uid(9), createdAt: Date.now() }; S.employees.push(emp); }
    emp.name = String(e.name || '').trim();
    emp.phone = String(e.phone || '').trim();
    emp.role = String(e.role || '').trim();
    emp.hireDate = e.hireDate || todayISO();
    emp.salary = Math.round(num(e.salary) * 100) / 100;
    emp.active = e.active !== false;
    emp.updatedAt = Date.now();
    save();
    return emp;
  }
  function addAdvance(employeeId, amount, date, note, method) {
    var emp = employeeById(employeeId);
    var amt = Math.round(num(amount) * 100) / 100;
    if (!emp || !(amt > 0)) return null;
    var a = { id: 'ad' + uid(9), employeeId: employeeId, name: emp.name, amount: amt, date: date || todayISO(), ts: Date.now(), note: String(note || ''), payment: method || 'cash', voided: false };
    S.advances.push(a);
    save();
    return a;
  }
  function advanceBalance(employeeId) {
    var bal = 0;
    S.advances.forEach(function (a) { if (a.employeeId === employeeId && !a.voided) bal += num(a.amount); });
    S.payroll.forEach(function (p) { if (p.employeeId === employeeId && !p.voided) bal -= num(p.advanceRecovered); });
    S.ledger.forEach(function (e) { if (e.type === 'opening' && e.employeeId === employeeId) bal += num(e.amount); });
    return Math.round(bal * 100) / 100;
  }
  function payrollLinesFor(month) {
    return S.payroll.filter(function (p) { return p.month === month && !p.voided; });
  }
  function payrollDraft(month) {
    var workDays = num(S.settings.workDays) || 26;
    var done = {};
    payrollLinesFor(month).forEach(function (p) { done[p.employeeId] = 1; });
    return S.employees.filter(function (e) { return e.active !== false; }).map(function (e) {
      var base = num(e.salary);
      var perDay = workDays > 0 ? base / workDays : 0;
      return {
        employeeId: e.id, name: e.name, role: e.role, base: base,
        workDays: workDays, perDay: Math.round(perDay * 100) / 100,
        absenceDays: 0, absenceValue: 0, otherDeduction: 0, additions: 0,
        advanceBalance: advanceBalance(e.id), advanceRecovered: 0,
        net: base, paid: true, method: 'cash', done: !!done[e.id]
      };
    });
  }
  function payrollCalc(line) {
    var base = num(line.base), workDays = num(line.workDays) || 26;
    var absenceValue = Math.round((base / workDays) * num(line.absenceDays) * 100) / 100;
    var deductions = Math.round((absenceValue + num(line.otherDeduction)) * 100) / 100;
    var gross = Math.round((base + num(line.additions)) * 100) / 100;
    var afterDeduct = Math.max(0, Math.round((gross - deductions) * 100) / 100);
    var adv = Math.min(num(line.advanceRecovered), Math.min(afterDeduct, advanceBalance(line.employeeId)));
    var net = Math.round((afterDeduct - adv) * 100) / 100;
    return { absenceValue: absenceValue, deductions: deductions, gross: gross, afterDeduct: afterDeduct, advanceRecovered: Math.round(adv * 100) / 100, net: net };
  }
  function commitPayroll(month, lines, note) {
    var posted = 0, total = 0;
    (lines || []).forEach(function (l) {
      if (!l || !l.employeeId) return;
      if (payrollLinesFor(month).some(function (x) { return x.employeeId === l.employeeId; })) return;
      var c = payrollCalc(l);
      var rec = {
        id: 'pr' + uid(9), no: 'PAY-' + month + '-' + String(S.payroll.length + 1).padStart(3, '0'),
        month: month, employeeId: l.employeeId, name: l.name, date: month + '-28', ts: Date.now(),
        base: num(l.base), additions: num(l.additions), absenceDays: num(l.absenceDays),
        absenceValue: c.absenceValue, otherDeduction: num(l.otherDeduction), deductions: c.deductions,
        advanceRecovered: c.advanceRecovered, net: c.net, by: currentUserName(),
        paid: l.paid !== false, payment: l.method || 'cash', note: note || '', voided: false
      };
      S.payroll.push(rec);
      posted++; total += c.net;
    });
    save();
    return { posted: posted, total: Math.round(total * 100) / 100 };
  }
  function voidPayroll(id, reason) {
    for (var i = 0; i < S.payroll.length; i++) {
      if (S.payroll[i].id !== id) continue;
      if (S.payroll[i].voided) return null;
      S.payroll[i].voided = true; S.payroll[i].voidReason = String(reason || ''); S.payroll[i].voidedAt = Date.now();
      save();
      return S.payroll[i];
    }
    return null;
  }
  function payslipHTML(rec) {
    var s = S.settings, cur = s.currency || 'ج.م';
    var emp = employeeById(rec.employeeId) || { name: rec.name, role: '' };
    return '<div class="' + paperClass(paperOf('invoice', null)) + '">' + shopHead() +
      '<div style="text-align:center;font-size:15px;font-weight:700;margin:4px 0">قسيمة راتب — ' + esc(rec.month) + '</div>' +
      '<div style="display:flex;justify-content:space-between;font-size:12px"><span>' + esc(rec.no) + '</span><span>' + fmtDate(rec.date) + ' ' + fmtTime(rec.ts) + '</span></div>' +
      '<div style="font-size:13px;margin-top:6px">الموظف: <b>' + esc(emp.name) + '</b>' + (emp.role ? ' — ' + esc(emp.role) : '') + '</div>' +
      '<table class="print-table" style="margin-top:8px"><tbody>' +
      '<tr><td>الراتب الأساسي</td><td style="text-align:left">' + money(rec.base) + ' ' + cur + '</td></tr>' +
      (num(rec.additions) ? '<tr><td>إضافات</td><td style="text-align:left">' + money(rec.additions) + '</td></tr>' : '') +
      (num(rec.absenceDays) ? '<tr><td>غياب ' + P_fmtQty(rec.absenceDays) + ' يوم</td><td style="text-align:left">- ' + money(rec.absenceValue) + '</td></tr>' : '') +
      (num(rec.otherDeduction) ? '<tr><td>خصومات أخرى</td><td style="text-align:left">- ' + money(rec.otherDeduction) + '</td></tr>' : '') +
      (num(rec.advanceRecovered) ? '<tr><td>خصم سلفة</td><td style="text-align:left">- ' + money(rec.advanceRecovered) + '</td></tr>' : '') +
      '<tr><td><b>الصافي</b></td><td style="text-align:left"><b>' + money(rec.net) + ' ' + cur + '</b></td></tr>' +
      '<tr><td>طريقة الدفع</td><td style="text-align:left">' + esc(payName(rec.payment)) + (rec.paid ? '' : ' — لم يُدفع بعد') + '</td></tr>' +
      '</tbody></table>' + footerHTML() + '</div>';
  }
  function P_fmtQty(q) { return String(Math.round(num(q) * 100) / 100); }

  /* ---------- daily table and comparison ---------- */
  function journalByDay(from, to) {
    var map = {};
    journal().forEach(function (j) {
      if (j.date < from || j.date > to) return;
      var d = map[j.date] || (map[j.date] = { date: j.date, revenue: 0, discounts: 0, cogs: 0, expenses: 0 });
      if (j.code === '4000') d.revenue += j.credit - j.debit;
      else if (j.code === '4100') d.discounts += j.debit - j.credit;
      else if (j.code === '5000') d.cogs += j.debit - j.credit;
      else if (accountType(j.code) === 'expense' && j.code !== '5000') d.expenses += j.debit - j.credit;
    });
    return map;
  }
  function dailyTable(from, to) {
    var jd = journalByDay(from, to);
    var map = {};
    function row(d) { return map[d] || (map[d] = { date: d, sales: 0, cogs: 0, purchases: 0, expenses: 0, count: 0, profit: 0 }); }
    var seen = {}, voided3 = {};
    S.ledger.forEach(function (e) { if (e.type === 'void' && e.voidOf) voided3[e.voidOf] = 1; });
    S.ledger.forEach(function (e) {
      if (!between(e.date, from, to)) return;
      var r = row(e.date);
      if (e.type === 'sale') { r.sales += num(e.amount); r.cogs += num(e.cost); if (!seen[e.ref] && !voided3[e.ref]) { seen[e.ref] = 1; r.count++; } }
      else if (e.type === 'return') { r.sales += num(e.amount); r.cogs += num(e.cost); }
      else if (e.type === 'purchase' || e.type === 'purchase_return') r.purchases += num(e.amount);
      else if (e.type === 'void') { if (num(e.cost) || num(e.amount)) { r.sales += num(e.amount); r.cogs += num(e.cost); } else r.purchases += num(e.amount); }
      else if (e.type === 'expense') r.expenses += num(e.amount);
    });
    Object.keys(jd).forEach(function (k) {
      var r = map[k] || (map[k] = { date: k, sales: 0, cogs: 0, purchases: 0, expenses: 0, count: 0, profit: 0, discounts: 0 });
      r.sales = Math.round(jd[k].revenue * 100) / 100;
      r.discounts = Math.round(jd[k].discounts * 100) / 100;
      r.cogs = Math.round(jd[k].cogs * 100) / 100;
      r.expenses = Math.round(jd[k].expenses * 100) / 100;
    });
    var rows = Object.keys(map).sort().map(function (k) {
      var r = map[k];
      r.sales = Math.round(r.sales * 100) / 100; r.cogs = Math.round(r.cogs * 100) / 100;
      r.purchases = Math.round(r.purchases * 100) / 100; r.expenses = Math.round(r.expenses * 100) / 100;
      r.profit = Math.round((r.sales - r.discounts - r.cogs - r.expenses) * 100) / 100;
      return r;
    });
    var tot = { sales: 0, cogs: 0, purchases: 0, expenses: 0, profit: 0, count: 0, discounts: 0 };
    rows.forEach(function (r) {
      tot.sales += r.sales; tot.cogs += r.cogs; tot.purchases += r.purchases;
      tot.expenses += r.expenses; tot.profit += r.profit; tot.count += r.count;
      tot.discounts += num(r.discounts);
    });
    Object.keys(tot).forEach(function (k) { tot[k] = Math.round(tot[k] * 100) / 100; });
    return { rows: rows, total: tot };
  }
  function dayDiff(from, to, days) {
    var a = new Date(from + 'T00:00:00'), b = new Date(to + 'T00:00:00');
    var n = Math.round((b - a) / 86400000) + 1;
    return n;
  }
  function addDays(iso, n) {
    var d = new Date(iso + 'T00:00:00');
    d.setDate(d.getDate() + n);
    return todayISO(d);
  }
  function compareRange(from, to, mode) {
    var n = dayDiff(from, to);
    if (mode === 'lastmonth') {
      var f = new Date(from + 'T00:00:00'), t2 = new Date(to + 'T00:00:00');
      f.setMonth(f.getMonth() - 1); t2.setMonth(t2.getMonth() - 1);
      return { from: todayISO(f), to: todayISO(t2), label: 'نفس الفترة الشهر اللي فات' };
    }
    return { from: addDays(from, -n), to: addDays(from, -1), label: 'الفترة اللي فاتت (' + n + ' يوم)' };
  }

  /* ---------- monthly target ---------- */
  function monthTargetInfo() {
    var d = new Date(), y = d.getFullYear(), m = d.getMonth();
    var from = y + '-' + pad(m + 1) + '-01', to = todayISO();
    var daysInMonth = new Date(y, m + 1, 0).getDate();
    var t = summaryBetween(from, to);
    var target = num(S.settings.monthTarget);
    var pct = target > 0 ? Math.round(t.netSales / target * 1000) / 10 : 0;
    var left = Math.max(0, Math.round((target - t.netSales) * 100) / 100);
    var daysLeft = Math.max(1, daysInMonth - d.getDate() + 1);
    return {
      from: from, to: to, monthLabel: m + 1, sales: t.netSales, grossSales: t.sales, discounts: t.discounts, target: target, pct: pct, left: left,
      daysLeft: daysLeft, daysInMonth: daysInMonth, daysGone: d.getDate(),
      perDay: left > 0 ? Math.round(left / daysLeft * 100) / 100 : 0,
      avgSoFar: Math.round(t.netSales / Math.max(1, d.getDate()) * 100) / 100,
      net: t.net, collected: t.collected, credit: t.credit, count: t.count
    };
  }

  function stockMovement(from, to) {
    var map = {};
    S.products.forEach(function (p) {
      map[p.id] = { id: p.id, name: p.name, unit: p.unit || 'قطعة', in: 0, out: 0, left: qtyOf(p), cost: num(p.cost), price: num(p.price) };
    });
    S.ledger.forEach(function (e) {
      if (!between(e.date, from, to)) return;
      /* opening balances are where the stock started, not movement inside the period */
      if(e.type==='opening_stock'||e.type==='opening'||e.type==='adjust'&&/افتتاح/.test(String(e.memo||'')))return;
      var m = map[e.productId];
      if (!m) return;
      var q = num(e.qty);
      if (q > 0) m.in += q; else m.out += -q;
    });
    return Object.keys(map).map(function (k) { return map[k]; });
  }
  function ledgerLines(range, type) {
    return S.ledger.filter(function (e) { return inRange(e.date, range) && (!type || e.type === type); });
  }

  /* ---------- print ---------- */
  function printerById(id) {
    var ps = S.settings.printers || [];
    for (var i = 0; i < ps.length; i++) if (ps[i].id === id) return ps[i];
    return null;
  }
  function defaultPrinter(kind) {
    var id = kind === 'label' ? S.settings.defLabel : S.settings.defInvoice;
    var p = printerById(id);
    if (p) return p;
    var ps = (S.settings.printers || []).filter(function (x) { return x.kind === kind || x.kind === 'both'; });
    return ps[0] || null;
  }
  function paperOf(kind, printerId) {
    var p = printerById(printerId) || defaultPrinter(kind);
    if (p && p.paper) return p.paper;
    return kind === 'label' ? (S.settings.labelPaper || '58x40') : (S.settings.invoicePaper || 'a4');
  }
  function paperClass(paper) {
    var p = paper || S.settings.invoicePaper;
    if (p === '58' || p === '58x40' || p === '40x30') return 'print-58';
    return p === '80' ? 'print-80' : 'print-a4';
  }
  function shopHead() {
    var s = S.settings;
    var logo = pLogoSrc();
    return '<div class="print-head">' +
      (logo ? '<img src="' + logo + '" style="width:64px;height:64px;border-radius:50%;object-fit:cover;margin:0 auto 6px">' : '') +
      '<h2>' + esc(s.shopName) + '</h2>' +
      (s.phone ? '<div>هاتف: ' + esc(s.phone) + '</div>' : '') +
      (s.address ? '<div>' + esc(s.address) + '</div>' : '') +
      (s.taxNo ? '<div>الرقم الضريبي: ' + esc(s.taxNo) + '</div>' : '') + '</div>';
  }
  function footerHTML() {
    var f = String(S.settings.footer || '').trim();
    if (!f) return '';
    return '<div style="text-align:center;font-size:11px;margin-top:8px;border-top:1px dashed #bbb;padding-top:6px;white-space:pre-wrap">' + esc(f) + '</div>';
  }
  function quoteStatus(q) {
    if (q.status === 'converted') return 'converted';
    var d = new Date(q.date + 'T00:00:00');
    d.setDate(d.getDate() + num(S.settings.quoteDays || 7));
    if (todayISO() > todayISO(d)) return 'expired';
    return 'open';
  }
  function createQuote(cart, customer, phone) {
    if (!cart || !cart.length) return null;
    var totals=cartTotals(cart,0);
    var q = {
      id: 'q' + uid(9), no: 'Q' + String(S.seq.sale).padStart(4, '0') + '-' + String(S.quotes.length + 1).padStart(3, '0'),
      date: todayISO(), ts: Date.now(), customer: customer || '', phone: phone || '',
      lines: cart.map(function (l) { return { productId: l.productId, name: l.name, qty:num(l.qty),price:num(l.price),taxPct:l.taxPct};}),
      sub:totals.sub,tax:totals.tax,lineTax:totals.lineTax,lineDisc:totals.lineDisc,total:totals.total,status: 'open', saleId: null
    };
    S.quotes.push(q);
    save();
    return q;
  }
  function quoteToSale(q, payment) {
    if (!q || q.status === 'converted') return null;
    var sale = {
      id: 's' + uid(9), date: todayISO(), ts: Date.now(),
      lines: q.lines.map(function (l) {
        var p = productById(l.productId);
        return {productId:l.productId,name:l.name,qty:l.qty,price:l.price,cost:p?num(p.cost):0,taxPct:l.taxPct};
      }),
      sub:q.sub==null?q.total:q.sub,disc:0,tax:num(q.tax),total:q.total,lineTax:q.lineTax,lineDisc:q.lineDisc,payment: payment || 'cash',
      customer: q.customer || '', phone: q.phone || '', fromQuote: q.no
    };
    return commitSale(sale,q);
  }
  function quoteHTML(q, printerId) {
    var s = S.settings, cur = s.currency || 'ج.م';
    var rows = q.lines.map(function (l) {
      return '<tr><td>' + esc(l.name) + '</td><td>' + l.qty + '</td><td>' + money(l.price) + '</td><td>' + money(l.price * l.qty) + '</td></tr>';
    }).join('');
    return '<div class="' + paperClass(paperOf('invoice', printerId)) + '">' + shopHead() +
      '<div style="display:flex;justify-content:space-between;font-size:12px"><span>عرض سعر: ' + esc(q.no) + '</span><span>' + fmtDate(q.date) + ' ' + fmtTime(q.ts) + '</span></div>' +
      (q.customer ? '<div style="font-size:12px">السيد/ ' + esc(q.customer) + (q.phone ? ' — ' + esc(q.phone) : '') + '</div>' : '') +
      '<table class="print-table" style="margin-top:6px"><thead><tr><th>الصنف</th><th>كمية</th><th>سعر</th><th>إجمالي</th></tr></thead><tbody>' + rows + '</tbody></table>' +
      (num(q.tax)?'<div class="print-total"><span>الضريبة</span><span>'+money(q.tax)+' '+cur+'</span></div>':'')+'<div class="print-total"><span>الإجمالي</span><span>' + money(q.total) + ' ' + cur + '</span></div>' +
      '<div style="text-align:center;font-size:11px;margin-top:6px">عرض السعر ساري لمدة ' + num(s.quoteDays || 7) + ' أيام من تاريخه</div>' + footerHTML() + '</div>';
  }
  function printQuote(q, printerId) { printHTML(quoteHTML(q, printerId), printerId); }
  function copyLabelHTML(label) {
    return label ? '<div style="text-align:center;font-size:10.5px;font-weight:700;border:1px solid #999;padding:2px;margin:3px 0">' + esc(label) + '</div>' : '';
  }
  /* ---------- المبلغ بالحروف ---------- */
  function arWords(n) {
    n = Math.round(num(n) * 100) / 100;
    var pounds = Math.floor(n), piasters = Math.round((n - pounds) * 100);
    var ones = ['', 'واحد', 'اثنان', 'ثلاثة', 'أربعة', 'خمسة', 'ستة', 'سبعة', 'ثمانية', 'تسعة'];
    var tens = ['', 'عشرة', 'عشرون', 'ثلاثون', 'أربعون', 'خمسون', 'ستون', 'سبعون', 'ثمانون', 'تسعون'];
    var teens = ['عشرة', 'أحد عشر', 'اثنا عشر', 'ثلاثة عشر', 'أربعة عشر', 'خمسة عشر', 'ستة عشر', 'سبعة عشر', 'ثمانية عشر', 'تسعة عشر'];
    var hundreds = ['', 'مائة', 'مائتان', 'ثلاثمائة', 'أربعمائة', 'خمسمائة', 'ستمائة', 'سبعمائة', 'ثمانمائة', 'تسعمائة'];
    function under100(x) {
      if (x < 10) return ones[x];
      if (x < 20) return teens[x - 10];
      var t = Math.floor(x / 10), u = x % 10;
      return u ? ones[u] + ' و ' + tens[t] : tens[t];
    }
    function under1000(x) {
      var h = Math.floor(x / 100), r = x % 100, out = [];
      if (h) out.push(hundreds[h]);
      if (r) out.push(under100(r));
      return out.join(' و ');
    }
    function group(x, one, two, few, many) {
      if (!x) return '';
      if (x === 1) return one;
      if (x === 2) return two;
      var w = under1000(x);
      if (x >= 3 && x <= 10) return w + ' ' + few;
      return w + ' ' + many;
    }
    var parts = [];
    var millions = Math.floor(pounds / 1000000), thousands = Math.floor((pounds % 1000000) / 1000), rest = pounds % 1000;
    if (millions) parts.push(group(millions, 'مليون', 'مليونان', 'ملايين', 'مليون'));
    if (thousands) parts.push(group(thousands, 'ألف', 'ألفان', 'آلاف', (thousands >= 11 && thousands <= 99) ? 'ألفاً' : 'ألف'));
    if (rest === 1) parts.push('جنيه واحد');
    else if (rest) parts.push(under1000(rest));
    var poundWords = parts.length ? parts.join(' و ') : 'صفر';
    if (pounds === 1) poundWords = 'جنيه واحد';
    else if (pounds === 2) poundWords = 'جنيهان';
    else if (!/جنيه/.test(poundWords)) poundWords = poundWords + ' جنيه';
    var out = 'فقط ' + poundWords;
    if (piasters === 1) out += ' و قرش واحد';
    else if (piasters === 2) out += ' و قرشان';
    else if (piasters > 2) out += ' و ' + under1000(piasters) + ' قرش';
    return out + ' لا غير';
  }
  /* رصيد العميل قبل الفاتورة دي، من دفتره: اللي عليه ناقص آجل الفاتورة */
  function invoiceBalance(sale) {
    var credit = r2(saleCreditNet(sale)), paid = r2(salePaid(sale)), ret = saleReturns(sale).total;
    var prev = 0;
    if (sale.customer) {
      var c = null;
      for (var i = 0; i < (S.customers || []).length; i++) if (S.customers[i].name === sale.customer) c = S.customers[i];
      if (c) prev = r2(num(customerOwed(c.id)) - credit);
      else prev = 0;
    }
    return { previous: prev, net: r2(num(sale.total)), paid: paid, current: r2(prev + credit), credit: credit, returned: ret };
  }
  /* ---------- ثلاث تخطيطات فاتورة منفصلة: 58 مم، 80 مم، A4 ----------
     كل مقاس ليه تخطيطه: 58 مم بيشيل الأعمدة وبيحط كل صنف سطرين،
     80 مم فيه جدول ٤ أعمدة، وA4 مستند كامل بمربع عميل وتوقيعات. */
  var PAPER_META = { '58': { label: '58 مم', wmm: 58 }, '80': { label: '80 مم', wmm: 80 }, 'a4': { label: 'A4', wmm: 210 } };
  function paperKey(p) { return (p === '58' || p === '80') ? p : 'a4'; }
  function applyPaperCSS(paper) {
    var p = paperKey(paper);
    var el = document.getElementById('paperPageRule');
    if (!el) { el = document.createElement('style'); el.id = 'paperPageRule'; document.head.appendChild(el); }
    el.textContent = p === 'a4' ? '@page{size:A4;margin:10mm}' : '@page{size:' + p + 'mm auto;margin:2mm}';
  }
  function pLogo(src, cls) { return src ? '<img class="' + cls + '" src="' + src + '" alt="">' : ''; }
  /* 119: مصدر واحد للوجو في المعاينة والطبع والـPDF — صورة متدفونة جوه المستند نفسه.
     اللوجو اللي رفعه لو موجود ومحمّل، وإلا اللوجو الافتراضي المدفون في التطبيق. */
  function pLogoSrc() {
    var s = S.settings;
    var src = s.logo ? (IMG[s.logo] || '') : '';
    if (!src) { if (s.logo) { try { imgSrc(s.logo); } catch (e) { } } src = LOGO_DATA; }
    return src;
  }
  /* 119: مفاتيح الورقة — أي مفتاح ما اتلمسش بيرجع لسلوكه الحالي */
  function invOn(k, d) {
    var v = S.settings[k];
    if (v === undefined || v === null || v === '') return !!d;
    return v === 1 || v === '1' || v === true || v === 'true';
  }
  function invMargin() {
    var m = num(S.settings.invMarginMm);
    return m >= 5 && m <= 25 ? m : 10;
  }
  function invCssW() { return Math.round((210 - 2 * invMargin()) / 25.4 * 96); }
  function prodOf(l) {
    var ps = S.products || [];
    for (var i = 0; i < ps.length; i++) if (ps[i].id === (l && l.productId)) return ps[i];
    return null;
  }
  /* سطور إضافية تحت اسم الصنف: الموديل والوصف والصلاحية، كل واحد بمفتاحه */
  function lineBits(l, skipModel) {
    var out = '', p = prodOf(l);
    var model = String(l.model || (p && p.model) || '');
    if (model && !skipModel && invOn('invShowItemNo', 1)) out += '<div class="p-line-model">' + esc(model) + '</div>';
    if (invOn('invShowDesc', 0) && p && String(p.description || '').trim()) out += '<div class="p-line-desc">' + esc(String(p.description).trim()) + '</div>';
    if (invOn('invShowExpiry', 0) && p && p.expiryDate) out += '<div class="p-line-exp">صلاحية: ' + esc(fmtDate(p.expiryDate)) + '</div>';
    return out;
  }
  function pSaleType(sale) { return saleCredit(sale) > 0 ? 'فاتورة مبيعات - آجل' : 'فاتورة مبيعات - نقدي'; }
  function pReturnNote(short) {
    return short ? 'المرتجع والاستبدال خلال 14 يوم بشرط الحالة الأصلية'
                 : 'المرتجع والاستبدال خلال ١٤ يوم من تاريخ الفاتورة بشرط ان تكون البضاعه بحالتها الاصليه';
  }
  function pBalanceBlock(b, cur, cls) {
    var r = function (k, v, hot) {
      return '<div class="' + cls + '-row' + (hot ? ' hot' : '') + '"><span>' + k + '</span><b dir="ltr">' + money(v) + '</b></div>';
    };
    return '<div class="' + cls + '">' + (invOn('invShowPrevBal', 1) ? r('الرصيد السابق', b.previous) : '') + r('صافي الفاتورة', b.net, true) +
      (num(b.returned) > 0 ? r('مرتجع على الفاتورة', -num(b.returned)) : '') +
      r('المدفوع', b.paid) + r('الرصيد الحالي (عليكم)', b.current, true) + '</div>';
  }
  function pCopyLabel(copyLabel) { return copyLabel ? '<div class="p-copy">' + esc(copyLabel) + '</div>' : ''; }
  function pFooter() {
    var f = String(S.settings.footer || '').trim();
    return f ? '<div class="p-foot">' + esc(f) + '</div>' : '';
  }
  function pWallet(sale) {
    var m = payMethod(sale.payment);
    return m.wallet ? '<div class="p-wallet">للتحويل على ' + esc(m.name) + ':<b>' + esc(m.wallet) + '</b></div>' : '';
  }

  /* ---- 58 مم: حراري ضيق، بلا أعمدة ---- */
  function invoiceHTML58(sale, printerId, copyLabel) {
    var s = S.settings, cur = s.currency || 'ج.م';
    var cr = saleCreditNet(sale), paid = salePaid(sale), rt = saleReturns(sale).total;
    var items = (sale.lines || []).map(function (l) {
      return '<div class="p58-item"><div class="p58-nm">' + esc(l.name) + '</div>' + lineBits(l) +
        '<div class="p58-row"><span>' + l.qty + ' × ' + money(l.price) + '</span><b>' + money(num(l.price) * num(l.qty)) + '</b></div></div>';
    }).join('');
    var totals = '<div class="p58-row"><span>المجموع</span><span>' + money(sale.sub) + '</span></div>' +
      (num(sale.disc) ? '<div class="p58-row"><span>خصم</span><span dir="ltr">−' + money(sale.disc) + '</span></div>' : '') +
      (num(sale.tax) ? '<div class="p58-row"><span>ضريبة</span><span>' + money(sale.tax) + '</span></div>' : '') +
      '<div class="p58-grand"><span>الإجمالي</span><b>' + money(sale.total) + ' ' + esc(cur) + '</b></div>' +
      '<div class="p58-row"><span>' + esc(payMethod(sale.payment).name) + '</span><span>' + (cr > 0 ? 'باقي ' + money(cr) : (rt > 0 ? 'مرتجع ' + money(rt) + ' — باقي 0' : 'مدفوع ' + money(paid))) + '</span></div>';
    return '<div class="paper p58" dir="rtl">' +
      '<div class="p58-head">' + pLogo(pLogoSrc(), 'p58-logo') +
      '<div class="p58-shop">' + esc(s.shopName || '') + '</div>' +
      (s.phone ? '<div class="p58-sm"><span dir="ltr">' + esc(s.phone) + '</span></div>' : '') +
      (s.address ? '<div class="p58-sm">' + esc(s.address) + '</div>' : '') + '</div>' +
      pCopyLabel(copyLabel) +
      '<div class="p58-hr"></div>' +
      '<div class="p58-type">' + esc(pSaleType(sale)) + '</div>' +
      '<div class="p58-row"><span>فاتورة</span><b>' + esc(sale.no) + '</b></div>' +
      '<div class="p58-row"><span>' + fmtDate(sale.date) + '</span><span>' + fmtTime(sale.ts) + '</span></div>' +
      ((sale.customer && invOn('invShowCustName', 1)) ? '<div class="p58-cust">العميل: ' + esc(sale.customer) + (sale.phone && invOn('invShowCustPhone', 1) ? ' — ' + esc(sale.phone) : '') + '</div>' : '') +
      '<div class="p58-hr"></div>' + items +
      '<div class="p58-hr"></div>' + totals + pBalanceBlock(invoiceBalance(sale), cur, 'p58-bal') + pWallet(sale) +
      '<div class="p58-hr"></div><div class="p58-return">' + esc(pReturnNote(true)) + '</div>' + pFooter() +
      (String(S.settings.footer || '').trim() ? '' : '<div class="p58-thanks">شكرًا لتعاملكم</div>') + '</div>';
  }

  /* ---- 80 مم: حراري أوسع، جدول ٤ أعمدة ---- */
  function invoiceHTML80(sale, printerId, copyLabel) {
    var s = S.settings, cur = s.currency || 'ج.م';
    var cr = saleCreditNet(sale), paid = salePaid(sale), rt = saleReturns(sale).total;
    var rows = (sale.lines || []).map(function (l) {
      return '<tr><td>' + esc(l.name) + lineBits(l) + '</td><td>' + l.qty + '</td><td>' + money(l.price) + '</td><td>' + money(num(l.price) * num(l.qty)) + '</td></tr>';
    }).join('');
    return '<div class="paper p80" dir="rtl">' +
      '<div class="p80-head">' + pLogo(pLogoSrc(), 'p80-logo') +
      '<div class="p80-shop">' + esc(s.shopName || '') + '</div>' +
      (s.phone ? '<div class="p80-sm"><span dir="ltr">' + esc(s.phone) + '</span></div>' : '') +
      (s.address ? '<div class="p80-sm">' + esc(s.address) + '</div>' : '') + '</div>' +
      pCopyLabel(copyLabel) +
      '<div class="p80-title">' + esc(pSaleType(sale)) + '</div>' +
      '<div class="p80-meta"><span>رقم ' + esc(sale.no) + '</span><span><span dir="ltr">' + fmtDate(sale.date) + '</span> — <span dir="ltr">' + fmtTime(sale.ts) + '</span></span></div>' +
      ((sale.customer && invOn('invShowCustName', 1)) ? '<div class="p80-cust">العميل: <b>' + esc(sale.customer) + '</b>' + (sale.phone && invOn('invShowCustPhone', 1) ? ' — ' + esc(sale.phone) : '') + '</div>' : '') +
      '<table class="p80-table"><thead><tr><th>الصنف</th><th>كمية</th><th>سعر</th><th>إجمالي</th></tr></thead><tbody>' + rows + '</tbody></table>' +
      '<div class="p80-words">' + esc(arWords(sale.total)) + '.</div>' +
      '<div class="p80-tots">' +
      '<div class="p80-row"><span>المجموع</span><span>' + money(sale.sub) + ' ' + esc(cur) + '</span></div>' +
      (num(sale.disc) ? '<div class="p80-row"><span>خصم</span><span dir="ltr">−' + money(sale.disc) + '</span></div>' : '') +
      (num(sale.tax) ? '<div class="p80-row"><span>ضريبة</span><span>' + money(sale.tax) + '</span></div>' : '') +
      '<div class="p80-grand"><span>الإجمالي</span><span>' + money(sale.total) + ' ' + esc(cur) + '</span></div></div>' +
      '<div class="p80-pay">طريقة الدفع: ' + esc(payMethod(sale.payment).name) +
      (cr > 0 ? ' • مدفوع ' + money(paid) + ' — الباقي ' + money(cr) + ' ' + esc(cur)
        : (rt > 0 ? ' • مرتجع ' + money(rt) + ' — الباقي 0 ' + esc(cur) : '')) + '</div>' +
      pWallet(sale) + '<div class="p80-return">' + esc(pReturnNote(true)) + '</div>' + pFooter() +
      (String(S.settings.footer || '').trim() ? '' : '<div class="p80-thanks">شكرًا لتعاملكم</div>') + '</div>';
  }

  /* ---- A4: مستند كامل ---- */
  /* ---------- فاتورة A4 بالشكل اللي صاحب المحل بعته (110) ----------
     كل الأنماط جوّه الفاتورة نفسها (a4CSS) عشان الملف اللي بيتشارك على واتساب
     يطلع بنفس الشكل من غير ما يعتمد على ملفات التطبيق. */
  function money1(v) {
    /* رقم عشري واحد لو القروش صفر، ورقمين لو فيه قروش — عشان ما نقرّبش فلوس العميل */
    var n = Math.round(num(v) * 100) / 100;
    var exact = Math.abs(n * 10 - Math.round(n * 10)) < 1e-9;
    return n.toLocaleString('en-US', { minimumFractionDigits: exact ? 1 : 2, maximumFractionDigits: exact ? 1 : 2 });
  }
  function a4Date(d) {
    var p = String(d || '').slice(0, 10).split('-');
    return p.length === 3 ? p[2] + '-' + p[1] + '-' + p[0] : fmtDate(d);
  }
  function a4Time(ts) {
    var d = new Date(num(ts));
    if (!ts || isNaN(d.getTime())) return '';
    return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }
  function pSaleTypeA4(sale) { return saleCredit(sale) > 0 ? 'فاتورة مبيعات - آجل' : 'فاتورة مبيعات - نقدا'; }
  function a4CSS() {
    return '<style>' +
      '@page{size:A4;margin:10mm}' +
      '.pA4{width:190mm;box-sizing:border-box;background:#fff;color:#000;line-height:1.5}' +
      '.a4t-head{display:flex;justify-content:space-between;align-items:flex-start;gap:6mm}' +
      '.a4t-shop{flex:1 1 0;min-width:0;text-align:right}' +
      '.a4t-name{font-size:1.35em;font-weight:800;color:#1D4FD8}' +
      '.a4t-sm{font-size:0.95em;font-weight:700;color:#1D4FD8}' +
      '.a4t-logowrap{flex:0 0 auto;text-align:center}' +
      '.a4t-logo{width:26mm;height:auto;object-fit:contain;display:block;margin:0 auto}' +
      '.a4t-gap{flex:1 1 0;min-width:0}' +
      '.a4t-type{text-align:center;font-size:1.15em;font-weight:800;margin:4mm 0 3mm}' +
      '.a4t-meta{display:flex;justify-content:space-between;align-items:flex-start;gap:6mm;margin:0 0 4mm}' +
      '.a4t-num{flex:1 1 0;text-align:right;font-size:1em;font-weight:700;color:#1D4FD8;white-space:nowrap}' +
      '.a4t-code{display:flex;justify-content:flex-start;align-items:flex-start;gap:4mm;margin:0 0 3mm;break-inside:avoid;page-break-inside:avoid}' +
      '.a4t-qr{width:20mm;flex:0 0 auto}' +
      '.a4t-qr svg{display:block;width:20mm;height:20mm}' +
      '.a4t-bc{width:55mm;flex:0 0 auto;text-align:center}' +
      '.a4t-bcsvg svg{display:block;width:55mm;height:11mm}' +
      '.a4t-bctext{font-family:monospace;font-size:0.78em;letter-spacing:0.6mm;margin-top:1mm;color:#000}' +
      '.a4t-mid{flex:1 1 0;text-align:center;font-size:1em;font-weight:700;line-height:1.45}' +
      '.a4t-cust{flex:1 1 0;text-align:left;font-size:1em;font-weight:700;overflow-wrap:anywhere}' +
      '.a4t-table{width:100%;border-collapse:collapse;font-size:1em}' +
      '.a4t-table thead{display:table-header-group}' +
      '.a4t-table tr{break-inside:avoid;page-break-inside:avoid}' +
      '.a4t-table th{background:#EDEDED;border:1px solid #000;padding:1.8mm 1.5mm;font-weight:800;text-align:right;font-size:0.98em}' +
      '.a4t-table td{border:1px solid #000;padding:2.2mm 1.5mm;text-align:right;vertical-align:middle}' +
      '.a4t-table .a4t-c{text-align:center}' +
      '.a4t-table .a4t-i{width:16mm}' +
      '.a4t-table .a4t-q{width:24mm}' +
      '.a4t-table .a4t-p{width:31.5mm}' +
      '.a4t-table .a4t-t{width:40mm}' +
      '.a4t-table .a4t-prod,.a4t-table th:nth-child(2){text-align:center}' +
      '.a4t-pname{font-weight:700;line-height:1.35;overflow-wrap:anywhere}' +
      '.a4t-model{overflow-wrap:anywhere;font-size:0.85em;font-weight:700;direction:ltr;unicode-bidi:isolate;margin-top:0.6mm}' +
      '.a4t-wordsrow td{border:1px solid #000}' +
      '.a4t-table .a4t-words{text-align:center;font-weight:800;font-size:0.98em;padding:2.2mm}' +
      '.a4t-bal{display:flex;justify-content:flex-end;margin-top:2.5mm;break-inside:avoid;page-break-inside:avoid}' +
      '.a4t-balt{width:84mm}' +
      '.a4t-row{display:flex;align-items:stretch;font-size:1.16em}' +
      '.a4t-row span{flex:1 1 auto;padding:0.9mm 1.5mm;text-align:right;font-weight:700;display:flex;align-items:center;justify-content:flex-end}' +
      '.a4t-row b{flex:0 0 40mm;padding:0.9mm 2mm;text-align:left;font-weight:700;direction:ltr;unicode-bidi:isolate;border:1px solid #000;border-top:0;display:flex;align-items:center;justify-content:center}' +
      '.a4t-row:first-child b{border-top:1px solid #000}' +
      '.a4t-row.peach b{background:#DCE7FB}' +
      '.a4t-row.grey b{background:#EDEDED}' +
      '.a4t-row.net b{color:#C0392B;font-weight:800}' +
      '.a4t-return{text-align:center;font-size:0.95em;font-weight:700;margin-top:6mm;break-inside:avoid;page-break-inside:avoid}' +
      '.a4t-foot{text-align:center;font-size:0.9em;margin-top:3mm;color:#333}' +
      '.a4t-table tbody.a4t-tail{break-inside:avoid;page-break-inside:avoid}' +
      '.a4t-table td.a4t-footer{padding:0;border:0;vertical-align:top}' +
      '.a4t-compact .a4t-table td:not(.a4t-footer){padding-top:.7mm;padding-bottom:.7mm}' +
      '.a4t-compact .a4t-model{line-height:1.15;margin-top:.1mm}' +
      '</style>';
  }
  function a4BalBlock(b) {
    var row = function (k, v, cls) {
      return '<div class="a4t-row ' + cls + '"><span>' + k + '</span><b>' + money1(v) + '</b></div>';
    };
    return '<div class="a4t-bal"><div class="a4t-balt">' +
      (invOn('invShowPrevBal', 1) ? row('الرصيد السابق', b.previous, 'peach') : '') +
      row('صافى الفاتورة', b.net, 'peach net') +
      (num(b.returned) > 0 ? row('مرتجع على الفاتورة', -num(b.returned), 'peach') : '') +
      row('المدفوع', b.paid, 'grey') +
      row('الرصيد الحالى', b.current, 'peach') +
      '</div></div>';
  }

  /* ---------- كود الفاتورة: باركود وQR فيهم السنة ورقم الفاتورة ----------
     الاتنين بيشيلوا نفس النص: السنة|رقم الفاتورة، عشان أي قارئ يرجعهم.
     مرسومين SVG بوحدات الموديول، مش صورة، عشان يفضلوا حادّين على الورق. */
  var SDCode=(function(){

    var EXP=new Array(512), LOG=new Array(256);
    (function(){var x=1;for(var i=0;i<255;i++){EXP[i]=x;LOG[x]=i;x<<=1;if(x&0x100)x^=0x11d;}for(var i=255;i<512;i++)EXP[i]=EXP[i-255];})();
    function gmul(a,b){if(a===0||b===0)return 0;return EXP[LOG[a]+LOG[b]];}
    function rsPoly(n){var p=[1];for(var i=0;i<n;i++){var r=new Array(p.length+1);for(var z=0;z<r.length;z++)r[z]=0;
        for(var j=0;j<p.length;j++){r[j]^=gmul(p[j],1);r[j+1]^=gmul(p[j],EXP[i]);}p=r;}return p;}
    function rsEcc(data,necc){var gen=rsPoly(necc),res=data.concat(new Array(necc).fill(0));
      for(var i=0;i<data.length;i++){var f=res[i];if(f!==0){for(var j=0;j<gen.length;j++)res[i+j]^=gmul(gen[j],f);}}
      return res.slice(data.length);}
    var V={1:{e:10,b:1,d:16},2:{e:16,b:1,d:28},3:{e:26,b:1,d:44},4:{e:18,b:2,d:32},5:{e:24,b:2,d:43},6:{e:16,b:4,d:27}};
    function dataCap(v){return V[v].b*V[v].d;}
    function pickVersion(nbytes){for(var v=1;v<=6;v++){var bits=4+8+nbytes*8;if(Math.ceil(bits/8)<=dataCap(v))return v;}return 0;}
    function bitStream(bytes){
      var bits=[];
      function put(val,len){for(var i=len-1;i>=0;i--)bits.push((val>>>i)&1);}
      put(4,4);put(bytes.length,8);
      for(var i=0;i<bytes.length;i++)put(bytes[i],8);
      return bits;
    }
    function toCodewords(bits,cap){
      var out=[],i;
      for(i=0;i+8<=bits.length;i+=8){var b=0;for(var j=0;j<8;j++)b=(b<<1)|bits[i+j];out.push(b);}
      var rem=bits.length-i;
      if(rem>0){var b2=0;for(var k=0;k<8;k++)b2=(b2<<1)|(i+k<bits.length?bits[i+k]:0);out.push(b2);}
      var pad=[0xEC,0x11],p=0;
      while(out.length<cap)out.push(pad[p++%2]);
      return out.slice(0,cap);
    }
    function interleave(blocks,eccBlocks){
      var out=[],maxD=0,i,j;
      blocks.forEach(function(b){if(b.length>maxD)maxD=b.length;});
      for(i=0;i<maxD;i++)for(j=0;j<blocks.length;j++)if(i<blocks[j].length)out.push(blocks[j][i]);
      for(i=0;i<eccBlocks[0].length;i++)for(j=0;j<eccBlocks.length;j++)out.push(eccBlocks[j][i]);
      return out;
    }
    function codewords(bytes,ver){
      var cap=dataCap(ver),all=toCodewords(bitStream(bytes),cap),cfg=V[ver],blocks=[],eccs=[],off=0;
      for(var b=0;b<cfg.b;b++){var d=all.slice(off,off+cfg.d);off+=cfg.d;blocks.push(d);eccs.push(rsEcc(d,cfg.e));}
      return interleave(blocks,eccs);
    }
    function alignPos(ver){var a={1:[],2:[18],3:[22],4:[26],5:[30],6:[34]};return a[ver]||[];}
    function newMatrix(size){var m=[];for(var i=0;i<size;i++){m.push(new Array(size).fill(null));}return m;}
    function placeFinder(m,size,r,c){
      for(var dr=-1;dr<=7;dr++)for(var dc=-1;dc<=7;dc++){
        var rr=r+dr,cc=c+dc;if(rr<0||rr>=size||cc<0||cc>=size)continue;
        var inRing=(dr>=0&&dr<=6&&(dc===0||dc===6))||(dc>=0&&dc<=6&&(dr===0||dr===6));
        var inCore=(dr>=2&&dr<=4&&dc>=2&&dc<=4);
        m[rr][cc]=(inRing||inCore)?1:0;
      }
    }
    function build(ver,mask){
      var size=17+4*ver,m=newMatrix(size),r,c;
      placeFinder(m,size,0,0);placeFinder(m,size,0,size-7);placeFinder(m,size,size-7,0);
      for(var i=8;i<size-8;i++){var v=(i%2===0)?1:0;m[6][i]=v;m[i][6]=v;}
      var ap=alignPos(ver);
      if(ap.length&&ver>=2){var a=ap[0];
        for(var dr=-2;dr<=2;dr++)for(var dc=-2;dc<=2;dc++){
          var rr=a+dr,cc=a+dc;if(rr<0||rr>=size||cc<0||cc>=size)continue;if(m[rr][cc]!==null)continue;
          m[rr][cc]=(Math.abs(dr)===2||Math.abs(dc)===2||(dr===0&&dc===0))?1:0;}}
      /* reserve format areas */
      for(i=0;i<9;i++){if(m[8][i]===null)m[8][i]=0;if(m[i][8]===null)m[i][8]=0;}
      for(i=0;i<8;i++){if(m[8][size-1-i]===null)m[8][size-1-i]=0;if(m[size-1-i][8]===null)m[size-1-i][8]=0;}
      m[size-8][8]=1;
      return m;
    }
    function formatBits(mask){
      var data=(0<<3)|mask; /* ECC M = 00 */
      var d=data<<10,g=data;
      for(var i=0;i<10;i++){g=(g<<1)^(((g>>>9)&1)*0x537);}
      var bits=((data<<10)|g)^0x5412;
      var out=[];for(i=14;i>=0;i--)out.push((bits>>>i)&1);
      return out;
    }
    function placeFormat(m,size,mask){
      var f=formatBits(mask),i;
      for(i=0;i<=5;i++)m[8][i]=f[i];
      m[8][7]=f[6];m[8][8]=f[7];m[7][8]=f[8];
      for(i=9;i<15;i++)m[14-i][8]=f[i];
      for(i=0;i<8;i++)m[size-1-i][8]=f[i];
      for(i=8;i<15;i++)m[8][size-15+i]=f[i];
      m[size-8][8]=1;
    }
    function placeData(m,size,cw){
      var total=cw.length*8,idx=0;
      for(var right=size-1;right>=1;right-=2){
        if(right===6)right=5;
        var upward=((right+1)&2)===0;
        for(var vert=0;vert<size;vert++){
          var rr=upward?(size-1-vert):vert;
          for(var j=0;j<2;j++){
            var cc=right-j;
            if(m[rr][cc]!==null)continue;
            var bit=0;
            if(idx<total){bit=(cw[idx>>3]>>>(7-(idx&7)))&1;idx++;}
            m[rr][cc]=bit;
          }
        }
      }
      return m;
    }
    function maskFn(mask,r,c){
      switch(mask){
        case 0:return (r+c)%2===0;
        case 1:return r%2===0;
        case 2:return c%3===0;
        case 3:return (r+c)%3===0;
        case 4:return (Math.floor(r/2)+Math.floor(c/3))%2===0;
        case 5:return ((r*c)%2+(r*c)%3)===0;
        case 6:return (((r*c)%2+(r*c)%3)%2)===0;
        case 7:return (((r+c)%2+(r*c)%3)%2)===0;
      }
      return false;
    }
    function applyMask(m,size,mask,reserved){
      for(var r=0;r<size;r++)for(var c=0;c<size;c++){
        if(reserved[r][c])continue;
        if(maskFn(mask,r,c))m[r][c]^=1;
      }
    }
    function penalty(m,size){
      var p=0,r,c,i;
      for(r=0;r<size;r++){var run=1;for(c=1;c<size;c++){if(m[r][c]===m[r][c-1])run++;else{if(run>=5)p+=3+(run-5);run=1;}}if(run>=5)p+=3+(run-5);}
      for(c=0;c<size;c++){run=1;for(r=1;r<size;r++){if(m[r][c]===m[r-1][c])run++;else{if(run>=5)p+=3+(run-5);run=1;}}if(run>=5)p+=3+(run-5);}
      for(r=0;r<size-1;r++)for(c=0;c<size-1;c++){var s=m[r][c]+m[r][c+1]+m[r+1][c]+m[r+1][c+1];if(s===0||s===4)p+=3;}
      var pat=[1,0,1,1,1,0,1];
      function find(arr,len){var n=0;for(var k=0;k+6<len;k++){var ok=true;for(var j=0;j<7;j++)if(arr[k+j]!==pat[j]){ok=false;break;}
        if(ok){var before=(k>=4)?[arr[k-4],arr[k-3],arr[k-2],arr[k-1]].every(function(x){return x===0;}):false;
               var after=(k+11<=len)?[arr[k+7],arr[k+8],arr[k+9],arr[k+10]].every(function(x){return x===0;}):false;
               if(before||after)n++;}}return n;}
      for(r=0;r<size;r++)p+=40*find(m[r],size);
      for(c=0;c<size;c++){var col=[];for(r=0;r<size;r++)col.push(m[r][c]);p+=40*find(col,size);}
      var dark=0;for(r=0;r<size;r++)for(c=0;c<size;c++)dark+=m[r][c];
      var pct=dark*100/(size*size);
      p+=Math.floor(Math.abs(pct-50)/5)*10;
      return p;
    }
    function encode(text){
      var bytes=[];for(var i=0;i<text.length;i++){var ch=text.charCodeAt(i);
        if(ch<0x80)bytes.push(ch);
        else if(ch<0x800){bytes.push(0xC0|(ch>>6),0x80|(ch&63));}
        else{bytes.push(0xE0|(ch>>12),0x80|((ch>>6)&63),0x80|(ch&63));}}
      var ver=pickVersion(bytes.length);
      if(!ver)return null;
      var cw=codewords(bytes,ver),size=17+4*ver;
      var base=build(ver,0),reserved=base.map(function(row){return row.map(function(v){return v!==null;});});
      var best=null,bestP=1e9,bestMask=0;
      for(var mask=0;mask<8;mask++){
        var m=base.map(function(row){return row.slice();});
        placeData(m,size,cw);
        applyMask(m,size,mask,reserved);
        placeFormat(m,size,mask);
        var pp=penalty(m,size);
        if(pp<bestP){bestP=pp;best=m;bestMask=mask;}
      }
      return {size:size,modules:best,version:ver,mask:bestMask};
    }
    /* Code128 subset B. Pattern table is the standard 106-symbol Code128 set. */
    var C128=[1740,1644,1638,1176,1164,1100,1224,1220,1124,1608,1604,1572,1436,1244,1230,1484,1260,1254,1650,1628,1614,1764,1652,1902,1868,1836,1830,1892,1844,1842,1752,1734,1590,1304,1112,1094,1416,1128,1122,1672,1576,1570,1464,1422,1134,1496,1478,1142,1910,1678,1582,1768,1762,1774,1880,1862,1814,1896,1890,1818,1914,1602,1930,1328,1292,1200,1158,1068,1062,1424,1412,1232,1218,1076,1074,1554,1616,1978,1556,1146,1340,1212,1182,1508,1268,1266,1956,1940,1938,1758,1782,1974,1400,1310,1118,1512,1506,1960,1954,1502,1518,1886,1966,1668,1680,1692];
    var C128_STOP=1594;
    function code128(text){
      var startCode=104,codes=[startCode],sum=startCode,i;
      for(i=0;i<text.length;i++){
        var code=text.charCodeAt(i)-32;
        if(code<0||code>95)return null;
        codes.push(code);sum+=code*(i+1);
      }
      codes.push(sum%103);
      var bits=[];
      codes.forEach(function(c){var pat=C128[c];for(var b=10;b>=0;b--)bits.push((pat>>b)&1);});
      /* 13 وحدة: 11 وحدة وقفة + شريطين نهائيين — النمط الكامل 1100011101011 */
    var stop='1100011101011';
    for(var b2=0;b2<13;b2++)bits.push(stop.charCodeAt(b2)===49?1:0);
      return bits;
    }
    if(typeof module!=='undefined'&&module.exports)module.exports=root.SDCode;

    return {qr:encode,code128:code128};
  })();
  function invYear(sale){var d=String(sale&&sale.date||'').slice(0,4);return /^\d{4}$/.test(d)?d:String(new Date().getFullYear());}
  function invCodeText(sale){return invYear(sale)+'|'+String(sale&&sale.no==null?'':sale.no).trim();}
  function qrSVG(text,mm){
    var r=SDCode.qr(String(text));if(!r)return '';
    var q=4,n=r.size+q*2,out=['<svg xmlns="http://www.w3.org/2000/svg" width="'+mm+'mm" height="'+mm+'mm" viewBox="0 0 '+n+' '+n+'" shape-rendering="crispEdges">','<rect width="'+n+'" height="'+n+'" fill="#fff"/>'];
    for(var y=0;y<r.size;y++)for(var x=0;x<r.size;x++){if(r.modules[y][x])out.push('<rect x="'+(x+q)+'" y="'+(y+q)+'" width="1" height="1" fill="#000"/>');}
    out.push('</svg>');
    return out.join('');
  }
  function b128SVG(text,wmm,hmm){
    var bits=SDCode.code128(String(text));if(!bits)return '';
    var q=10,n=bits.length+q*2,out=['<svg xmlns="http://www.w3.org/2000/svg" width="'+wmm+'mm" height="'+hmm+'mm" viewBox="0 0 '+n+' 100" preserveAspectRatio="none" shape-rendering="crispEdges">','<rect width="'+n+'" height="100" fill="#fff"/>'];
    for(var i=0;i<bits.length;i++){if(bits[i])out.push('<rect x="'+(i+q)+'" y="0" width="1" height="100" fill="#000"/>');}
    out.push('</svg>');
    return out.join('');
  }
  function invCodeBlock(sale){
    var t=invCodeText(sale);
    return '<div class="a4t-code"><div class="a4t-qr">'+qrSVG(t,20)+'</div>'+
      '<div class="a4t-bc"><div class="a4t-bcsvg">'+b128SVG(t,55,11)+'</div><div class="a4t-bctext" dir="ltr">'+esc(t)+'</div></div></div>';
  }
  function invoiceHTMLA4(sale, printerId, copyLabel) {
    var s = S.settings;
    var b = invoiceBalance(sale);
    var prods = S.products || [];
    var rows = (sale.lines || []).map(function (l, i) {
      var model = String(l.model || '');
      if (!model) for (var k = 0; k < prods.length; k++) if (prods[k].id === l.productId) { model = String(prods[k].model || ''); break; }
      var pimg = invOn('invShowImage', 0) ? imgSrc((prodOf(l) || {}).image) : null;
      return '<tr><td class="a4t-c a4t-i">' + (i + 1) + '</td>' +
        '<td class="a4t-prod">' + (pimg ? '<img class="a4t-pimg" src="' + pimg + '" alt="">' : '') +
        '<div class="a4t-pname">' + esc(l.name) + '</div>' +
        (model && invOn('invShowItemNo', 1) ? '<div class="a4t-model">' + esc(model) + '</div>' : '') + lineBits(l, true) + '</td>' +
        '<td class="a4t-c a4t-q">' + esc(String(l.qty)) + '</td>' +
        '<td class="a4t-c a4t-p">' + money1(l.price) + '</td>' +
        '<td class="a4t-c a4t-t">' + money1(num(l.price) * num(l.qty)) + '</td></tr>';
    });
    var invF = { cairo: "'Cairo',sans-serif", tajawal: "'Tajawal','Cairo',sans-serif", almarai: "'Almarai','Cairo',sans-serif" }[s.invFont || 'cairo'] || "'Cairo',sans-serif";
    var invStyle = 'font-family:' + invF + ';font-size:' + (12 * (num(s.invScale) || 1)) + 'px';
    var out = '<div class="paper pA4' + (rows.length >= 16 ? ' a4t-compact' : '') + '" dir="rtl" style="' + invStyle + '">' + a4CSS() +
      '<div class="a4t-head"><div class="a4t-shop"><div class="a4t-name">' + esc(s.shopName || '') + '</div>' +
      (s.address ? '<div class="a4t-sm">' + esc(s.address) + '</div>' : '') +
      (s.phone ? '<div class="a4t-sm" dir="ltr">' + esc(s.phone) + '</div>' : '') + '</div>' +
      '<div class="a4t-logowrap">' + pLogo(pLogoSrc(), 'a4t-logo') + '</div>' +
      '<div class="a4t-gap" aria-hidden="true"></div></div>' +
      '<div class="a4t-type">' + esc(pSaleTypeA4(sale)) + '</div>' +
      '<div class="a4t-meta"><div class="a4t-num"><div>الرقم : <b dir="ltr" style="unicode-bidi:isolate">' + esc(invYear(sale)) + '/' + esc(sale.no) + '</b></div></div>' +
      '<div class="a4t-mid"><div>التاريخ : <span dir="ltr" style="unicode-bidi:isolate">' + a4Date(sale.date) + '</span></div><div dir="ltr">' + a4Time(sale.ts) + '</div></div>' +
      '<div class="a4t-cust">' + (invOn('invShowCustName', 1) ? 'اسم العميل ' + esc(sale.customer || 'عميل نقدي') : '') +
      (sale.phone && invOn('invShowCustPhone', 1) ? '<div dir="ltr" style="font-size:0.92em">' + esc(sale.phone) + '</div>' : '') + '</div></div>' +
      invCodeBlock(sale) +
      '<table class="a4t-table"><thead><tr><th class="a4t-c a4t-i">#</th><th>المنتج</th><th class="a4t-c a4t-q">الكميه</th><th class="a4t-c a4t-p">السعر</th><th class="a4t-c a4t-t">الاجمالي</th></tr></thead><tbody>' +
      rows.slice(0, -1).join('') + '</tbody><tbody class="a4t-tail">' + (rows[rows.length - 1] || '') +
      '<tr class="a4t-wordsrow"><td class="a4t-c a4t-i"></td><td colspan="4" class="a4t-words">' + esc(arWords(sale.total).replace(/ألفاً/g, 'ألف')) + '.</td></tr>' +
      '<tr><td colspan="5" class="a4t-footer">' + a4BalBlock(b) +
      '<div class="a4t-return">' + esc(pReturnNote(false)) + '</div>' +
      (String(s.footer || '').trim() ? '<div class="a4t-foot">' + esc(String(s.footer).trim()) + '</div>' : '') +
      '</td></tr></tbody></table></div>';
    /* 119: رقم هامش واحد بيظبط الورقة المطبوعة والـPDF اللي بيتبعت */
    return out.replace('@page{size:A4;margin:10mm}', '@page{size:A4;margin:' + invMargin() + 'mm}')
      .replace('.pA4{width:190mm', '.pA4{width:' + (210 - 2 * invMargin()) + 'mm');
  }
  /* 114: نفس ورقة A4 بس نسخة مخصّصة للمشاركة — مفيش @page، ومفيش min-width،
     واللوجو محدود، عشان مسار الرسم على الموبايل ما يبقاش تقيل. */
  /* 115: ورقة المشاركة لازم تكون نص واحد مفيش فيه أي حاجة تتحمّل من بره.
     اللوجو نفسه (12 كيلو) متحوّل data: URI ومدفون هنا، فمفيش صورة تتحمّل،
     ومفيش ملف يتعلّق، ومفيش أي طلب شبكة. */
  var LOGO_DATA = 'data:image/webp;base64,UklGRuAvAABXRUJQVlA4INQvAADQigCdASoAAQABPikSh0KhoQnUwuAMAUJTdwufh1zA/znYnV+7X/Wv25/s37jfK9Wv7X/cv07/bv2y+VnVd0R+vvp1eR/qf+5/vH+Q/8f+a+ZP90/4H9w9yP6K/8fuBfqD/vP7j/mvaO/ar3C/uH6gP2f/af3cf8R+4PuV/tH+s/Yb4Av6t/mf/h7YH/R9hn92fYW/an/4euZ+4P/Q+UP+s/8D9u/gU/YP/1+wB/4Pa7/gH/u6y/q//JfxV/Zvyd/r34z/1H/w+u/418+/Ufx0/r/+7/03Sb6S/3n5Ae5X8a+wH17+1/sJ/a//X/xfvn/J/6z8oPyA9rfif/PfkZ8AX41/Hv67/ZP7r/jf7P/3f+Lx1+t/6j0AvWv5p/bf7v+1n95/bb2lP6z8uPcb7B/6b7gPsA/kf8t/tP9m/bT+/f+76177X7L/0/2A+AH+Sf0v/Qf3T/Of9v/R///7Yv5H/ff4j/Pfs97aPzv+/f7v/Ef5H/1/4z/////9Bv5D/Pv8z/bf8n/1v8T//P+59zHr7/Zz/q+5/+s3/h/P831KZk+HNThtRd0JX/VnyEnTutCCyQ96kPUH4Rd0JX/Vno1FEVRIz4/IAmNra/vr2zRPm9Z8bMdKZpFsP7inWm4cwC5eHNqH+TcKQzi5FMOB9GGceYjtjI1sa6DcdkrDFEsWTMpW7NWkT/wYtF+N1TUWW7RPm9KHNFoUGrIbWOprjAuyFaj+cUIG6YuIo7VOSFPlf6ivz+7r5/NGrU7J48XqoYHy/m/yVXBe6imIbybGOVvqY0My24NQz08LtwO+JleLvWfIRK65Myxy3xQ6MmKY2c/E2u33WDJEhyLPaaadSnOSwETqtsLsR33xnHmH60Rt9lyrsFbpxaIVk5J/rRA49iwGot2NDNSF3fifw3cs+P/ZjPpjWo6rWvGUbHcM440ya8NJv09h0YGL/ED2upXZnLH7N1Msckt4vEOHKRgRqKGkB04rgmWBuJKQEo6NdpJearhw3QW0VhhbQUryuraqxILtr4nSJiXDLjm9ncuyu33TD7BSqxEVE9exuqwlnHYMsSkrBcbeZyz+rXB/xk0qzIKF3Uma+gsc5GOuF5BdAiAe632b85NI3PufUmO9OG+H8MqPL6gLmZ/6gMmimlIH3HVvmzTsyIOnVxHasC5zRGstiXisW+kbMYt1OE0BloRhdi6OjK4yQYigVD1UyP4KGtyjVZuGYqD8OXWBbsTa2Dr3Gri7H837PJUkayHdv0jnY/ryMjxCG9mp8Ny4qyDnAPQXWdDoLytilyzxprwlr0MSb0GoyWcSbcX6SL83HChrdeLQ5QLsFzJ0Y6dKme7SvNaSb+nkPp8ZuO/e/Xm+JoImX0tVV1S+nt65fq2sHQ5GwLTS4Zv54OsAHdlblVHrzgqf5fHBRsy34crwV+e7KTBa7ThWjz/pjw4tAO+VVf9ReFNKgxj1q+17cKH7YMePNADZgjHrQHtz9orcPE7YzrAA/v/oQAXp0OMu8UKGyBoqSSwdCvKhvhWf4qt5TF+2oZ2Ln2qPgANzSOQHVKC8s5TVAv7SHePTgQASz7XQvWqeN+Fd6IXlPwumk3Q/P3hOR85qEJtjclb0zQfkc07WKEwVDtG2/UAB5MwuUjL6DC9vEyQvGfWfOZ61I0v3e1XFelt0/+4Bbbk9pOKhrnl6oBKS/PRFKXVntyHwOlqQ7ePj3Yi7d3ZBDjxtQTyRc4/V1Q1wHaIzyv53WOOM5aqTUDkRJgk9m2F7osnQR+o2LggADgIrlJHfdUC91OaloUBdKSKPZULp1FbnJEb/4q1T9UFwvGegzMXQGJhT7+K0ouZaq7fEIo0/zcrHt4k71ELyaOBvIEfbBr0KT0YmX4nxjY55O8/AkmjEAJDyJpUZ1Nxw4aG+T66i38vAnmLYI+Q5n8+KAsqE8bOZXW99BH6DwAU2ld1k16hky2peJO5kcXhDjplGUKbCjdfuif00ukGiAvR9GOMePX65K/bm5ndY4bwU3PkHupENwWiRRAuvacwg//v72p/jXaIutf6IHLw6HuaFH9CRJjeI6a00PpyO/j4YK9ciOUtVZjSZLVJYNLaCDnWcUpXbBwuH2Db4PgjAnzHwiew1rQ4EgYAOFu2kvD6G4gqcdpTsIM7T8AUPRwL6sXIJVqhM36Efq/AcBkUO2YObld2Glm1biseDcoY74aJkom7rvHx7J2UUjNgsfm6wGJuCNmtjZqU6lXFdULMPoMWi7+YTbqPOZa869j9a1JfcQIqlQz3Q+34fWcV1wDxrq4BzyJ92P3KYR+MZStmW3ZuiH7ujOqv4s+Sm0us9kVhgvzxI/MniNkP1XPeshihcCmsef5U21KG5LQV1Wx4DyUuTpC4t6mS8Pibb86MjMKxK3XYRp+k0lJlPyU/ZM/okLMln34vGjE2nFWzrYkOSBV87FMb5ZNDI4UwIPjUZ0YKwWMkXZZx3Z0xjdC1ORE5Zj5SZ2YFvr0cv71I+UDXZHaE5KfEjD8YetJ7jpDFYSDTl98mnUQGb37Im3J2t/B70qnN5qIo2KBAPgU8m13PalPY0SmLcViLlWg+/rKWMIHC/DBAMKe7X8J+c3S4N+54PM9Ht/JgySi9Y/wGGIxvh7NCGW0KEPIVrNYwYDDchJSSD6mlfRYtPcZp/1/A1s34mj1CufTf8yEaagsB9dZVF3mGJxs4lZG3nV2VX53ozBUX2IHgRgwNvsHQE/pGZ00pyY7p3UpRaU3imb6kdogAphgkbaSiWiUG5nghZKiBOlt3L0OovF7zxyK5eqHH3u2UYnjsJ70UOG81S6uKfsrMaCOsAte2K6Huwkeni/h8wTWbgl6SW16xaSBQPlODCGAmMhyVWeKKREAoSfnosc2roNu1hjvIIWd6ACXkk5fvWIvYNX5ZOqaxdzssfmTWhR3BqmyGmgJ2+M2AYnQNUO+5qjDr2o107x+gvavywGO4ZFget9nWMSJCriHALtNjiqH3mJKw1CV3SqL6WjLKbedfeGsOHrAPx2lGiUUS8W4x1bJqrKjaKjsnXuUHX62uLDmmIvjm4oHq4aVVAgAn0d1eYXkrSegl5QImHgKUCO4yuBKUWJQjnvMGDCq2YGIatmvGAIVZJMa36XbbIrn7WvW82n17OhRxjjTZU0lQ9CrhVjMnbeQMg8p0THYUZ3KTt5wbujtmw26KucujJpEZ1tpRh5FU4tEYBiU1B9lTTb0xHyib3FizyKAgtCmJo3MZwD5U+WBGB1nDLQgv7tSluBiourwKBuUt4hh7y7jGCstblG4ulXIhMMkDhwmkH0A/+f//1JsR4POTpYR78WKHAB09zf7cZmNSC2TnfNvb8401aPWFdhUQ34Q8K2+EruXZKXDePOPNfL62NP9ONvruL7XXLzirIuWQzrj2QHs/XJBb+hxw6s6vULOoG10Sm5cSOsdq6qgUrKK4LzDMwL5+/j1zXiXhGMsypBYug8w+vOu0P5oTPg5UVn9HSMUDouLDl/q2EiQAmU63zXfYWT76Ymwu0p7vq62547DuynNZTBNhbIKO83zr5k6oCosegBIvavYLnuvxJDWngQbiMHy0OWDVoeAo9PCWgcP9qgAY/9jZhXS8rKVYAygBTpFNgNq8qKseHV87aLfoeDtfe56w0Dr3X/x3nVtKfLOaZ/MWjBQQjbpxylYegcRfXXj0VSjGAU8v/Y4oYNgVse9m0wzbjXmd6YVm++X/5gEPf7DpWyabTdMCfNkxOEWl2q9i09vH9cuGV4qOEaDryH2mFcsURg8TAAXPvyqNYGI6tCX8reawrqEDVtioGxU/cGkummpBauJZi+/2wHFM1IDrXr7mkY7lfszdrZ6hfZlgjEHnHialUxdY/AX+O3e0ut+RQmVtT4Ama5G9XKF5Gp0HkBd/90jJTi+HPau5Pd6Wpx7rqVD7fvD+GqxiMH1QwC6D/YVGqgEBeJ2dZHC0r4f199mxJ9xJeBC7QXNWaPghx0ysjB73M2QySGh4/J8mtgM1vSx/PYav3YdsQFU8aUdPYik455GUfiXiF7zzNrig+whVgXbxbUXPu2RazoUdNZuGSKb5wwqsZnbfYvr8bdXqchY/2Li2mvW897h+fIGqXhFsQbpaWwT92dNPPRDgup66b5emRA+j8v5FglDtPzv82i9lQAr9dtPNn0a7AfxRtMVKqhexZt1fSX+5ib4llxDwsXuevPf6cGuLauhCRteAaFgUqg6OltYscOWDH4X/8imIh9Pmqma2TZiTg7YUIWjEY08VPBN6UIg9Dl3r3In4MPY7ysUlpXH/nCuwHVRQoJL5Fi6hKwfPw0y5hOWnZfTvyDEeNw5IG/B09Ld++L1WLIRtDjL7aEbnFTfnnRo6tTC89cGccY0yuw8Dfe83MBaQb3zsGmKdHn0GEkUtR5kHGDC290UnGaxpjy778Fa3/z9rhGtOZ4otJc8laLVWry3Aheb3CrP5B+NZ7iY1GL4AEUIvrUlexXQOuqL50AGosURd6B+ypsyawTpAkxehnNKFt6Pf7xad84ywE5AJVQg1RKBCtjgfOnE65IMKn9jel4OwibL1cilH6OWvA+Y9XC47D0IFmMn7dsRb09FwZDIhx8HbCaCOvIvrGGcut58wPdl+bFpuxgrjEZkxk+2DrQtBnYHJ2grggG6ebXgFxZeBK2Wuv5e5x/xUGpcK9sKpiv30lvosetS7KCKpz+gNhYrwvitCwD/VyfpV5pHB3PLKdE3P8h4RB9CFH8Ah0ks3KzQqHEHtFBNTVb4fsqWMMhOHpUvTudPpzEdJ7Dq9pQZmKqTN4YA6p9oHLSJ3fq0NTnm0CN/VSvw7mX3KWY9QPv3uHJVSJqLdN3o26DWYKoLxO8yHN19FzMlomQJVZl2Wz30DDS0tYVn9EMwKr750fP8hGggWicVFn1uLOXQBFQKfSBZpQXAS2wvv8OZDIixRs6dIRUVrUP1ayB8OmMKJP0DQXctBsi/Oy3rjjAJ+eJ9CJwu/p31hkuHIiK/pqk7cPbBpgL6HKMGeZGca1IWQIak0m7o2A9PcT5mmUoMWJfxZXR2bNqlmT6fPCIB6w+hUYyMjHsgspkCRonfRqjdR10ODSCxbxCKMnKRGdq1mC22nMa2qqLMCaFYVoIo51HY3iHxriKDhmgU94Xr2kWaeWJoc/r4YRhjRvs0ZmSmG6U3apAw38FHcoPAF6TjEq7NYPSOhMgnT857ddrshXe4zOfJdTQCPcx5CacEPOW6jCqrJlNjoOIq9Hu1et3HEcUP8NmOLfyNS8i7zH/raeRYygo1kNl4kWIzijeqdkiM6WbuvpmRmMm2BZ9Z8siVQreVwyEZZZD77mxyFtLYO6VuqZrdWATouYA2wgcqYOia6xPbo7gRcANUEkPNcEZODAYgq7+s6LGFIjct5xu2ETZXhnh0870A1VqJa+GpslOxeDCNx53S0opsAoKpQAcNhPQ/a0YEBovIs+JDKS7z5dDAauY7F3vbms9nTUu+EecXvepIx5Q3uEBn1X6hj0lgAtKDjx9pz8QSwMoXyQoUZrDNHME+vKbVExhLbiQxLx1vhoaVFFmytXF1nVnno+lp7HKdAGr64hdW1YtHDVE7aThQzFgYjz3odQoPGiyEXnIn5cx6zvTPw30IjNufX+8wd8UZT6P3UO7wb1ZXdx9sbWpMNM5+JADVbDeNUS4nEQRZjIzsBqnpRLcQq8k2Qe9Kf6j9pnoZo4MvTJey1eAKpcGFUjSx5dHTiNxuaZ3yHVpyzq7+7a/+wIRagtkXy10AtIvwCHP+RvFMXGw64WJRYgjTLF7B2HxozNS1CiR3UxtSiF6gE3DPReWJdIivFruQpEedZObmTNzmiz0IIhZBGPgZ7w7s7ixsCHqsfwPiwEdJiMch4AFLzkBjIrDIqpzpwhpheB3ageXoxftVv6QRVv04TXyFQEw910IWC47YpBgA50B1zymnuu6UyjL7eVCDDEN3GKSmSsolfa8M7EaoCObRZbZa9/eROxkEUlw93PUiCVpKtdAzxWejhsGOHfk7K165+HY0iygPPaXJ708Aaozb5Cmvdv+gqjhWUr2YWw9b4ZL04l6GysPdLQ4l9ZUP1qzrasWam0RkZ8xzJnSM4f6n5keAdQq/xduLB+Jb4MwZfGPLuRD4u2HiomZuos/wiUMiLTbwOb0MHqeAKInyzQhEJVFWrN+UG1rK1w6rYyO8G4f+bHRdxKZB0D5sXJzQXYfzzIDsgEEMmRnKYAxIMXxpwzrmldK8nKDNAaSU4AwJcdLuaCd000X7Yk+LA5jgFJ5H4TGhJUF84MU8ghthFCB5IdcdESq+xTeqPOHmC5BUKZnvBDDaT+sMp8u0AuREmzJC1mL8ij1x59rtQQntgezU2pzEhurVep5BD68a0kJzLevysp+X4WGyFj9a9P6T4zsszt3eKh/l7fi230tP6B1kYGTV2EtKZnn86IBUUqj+DRIhpmfcjjah7j3CZZhZzloQrCyZASgX3BrWF70TUnMVXwFEn1Kq33V4ZLYmyeU7wcCzoTEFnIX277bQyGp66gXj+my/uKEof3uSs816TJGYQG6U1FFfWGmAQHjK4p/dKB8hFEaNSsvHBvRMIpfH4883TPQt7CHeniIAnozftFVrSwQL6sV46N6Aw3blxzA7DvcoUXXXevYXdbXrTk2txwEYKPEinnCHj/hl3fhI+OotANvf0Z/c1sIIUdgzgACplfsZoR5gMtZ79v7IAgU9vtoaJjyU7lQDo6nWwrlJNtFchmJp0oaa20luv25naAi5V9aabQH/xPgl080FdoZUqwzjknlR3Zcry1z/9+CpPTCchnkQGxCP30Qb+6Gh5n4Loz0gQ3tKnom6xWD8ywdj50xkGrVkGUtaf9WiXVbwcxE/Uu3X7maBEpw487MXbq0WdHurHbATDJw0a5x1g4KIu6TqnrILnntbfiQh5Q//kPfwzD34rZIa0VJbmZrPdhpV7+TvGQhtAUOxjlTbQpTxlmHRe9xT7CToGumxKg0INVe16aVvqBMMxX9KtTDN2zrm4x9EKLqbBlQpfD2KpjPpcyHITL1lN5ne/IwoUfItkdvGheNneDTrlSaOx8WrDHlsAvg+hTXhlcexDWPtgNgG6GIPRC+2qlHUuIKj5hcuDLD8sH0nqEpJdVDxj3TQsWAQ0cULZ7g24Kkq6EzrB6o5mOCCh3qRh9EXp/XmMMog+eHFVKZ8Vv57acCqdKbyU4fjyTELVtJ17ENV8AF3JbQjcFN8A5b5zzZpSDQ+tFFfXkQLbdoXUObRPsbklVX1qNUobT7uVYhGOKQPw2s5nMKEZqQB7kZgRHGiTJwNr262M796uA23PE2OrVpo6rM95Px6+OOJGd4J2gT7dKCB1pz4fY1LYx27QLLBUfi0gBlehNdY1yKUOKJ3OkioqUe2/WVgEnnfg6JtwdZF8Kj/mvadeJ2VPY/P/PIm3ta71yezXDjXA/EVQKESTyvxkJCfKeYFlumRgoE/+WkOLlYY0J4SHL7SAoU59ctiTI9buqQULk2oTNejfK/43esX/0KTtJOeqU0ZXy9DRbGiem0y+sdE5ZEosMrNY7QV4fMparMJviFm/oou2D6M0bgxORjFg7P0fURroTpsXtn1YrCiqhBVRNXdDsvacgc2WVbdcmJ2QwcNkbaH3nioSBkBjGlNpwCxB+Uay1N8JuPEkueHuxcgDJE1WPQwEiKILE9PewW1Ve6RznUUoN+Nu0h0oWsRp1PchScGuYIx5Ha/oUEfx+2PgbV6onndoQxIJk1Bd0BMHDp7xRQtK66A98dK9XBCywGnYKhJj3pEG/S0a++yqv2yXGVDb2ZU5Cv9NYsRiQ5dlxa3dPTQAUW9TfHLnjWbjuUE/VhT4LpdoFLs+01GgNI9/0HU2Y+ws1d0TseKMP+00Bxw7Qxrd0+hVzDh/lgg7XhvTaDKzzZW+3RD8VH6SI/gAccdEe5BjpExKSDBXii8k7jtl/sCNIl+s4Lk6AYu8Xs7xDWovZf7xtRtdc4WbMqBDmQ3EDNGk9EWLCNJmxJ0TKO9c5CTui4j5DjxbDYIm6RHNufB+vcDliXfLQW2/plNHpSFi1WAOW3nkZCDzCLtd9kAjbq01watJC4PqPxbUld6joYujNYb6l6DYf3m/J3H9Mf+TG6JJGTZc/a5Mu1+qM7KVdM6gdSRjqyaT20s8OzzY+5LQIYS50khsVMH4ia27Pm2nGuwRF1tcVvXLetF+a7XLq37rCIQccRi3LNs/mfD+Bm/EV4gsc9xaMMH/54Yu/eXYBl8qVnnAp7bVIJ+AQzLF26APLxuxFHWU03HxLorQ/5dqDlgMXaB+NkoE4Z5XOxs4jcdM5UoYACLWkNHq7b0YGDb3MnI0D3tEPVXhjMb+pluiRwAgxIUqCuCA5bzT1x+9rRH9kia+f5kEFnUexO6/N4h+QC+p7XfVHhMvdHxCQAZq5BYdK8CycRtsE9IFlkrDS5XAhUAfNyD6fpbi97X4H3p4XJ6KgLE1CWTvDl9X/uhbNSb+w7QFWBMhR6rWSZgV8sZXZq+Dxd1TyoVzNgqXAj38W8Vsj0P+DNEvU2pvRk1uXe/7Tu8PSpqjDtbMH7brJ9jC9BM++wttRMIoZI/aqq5mJDLfDElYSecVKztnKeXgrre5xqtCFlOBxD2rfptsSbWWHburAGORiXa5l+FKw3KnN8SVU7Y7kmuI4NA/MkBLaIa2+Bxn3yQQJ4K3OKan5fKTotlhHtj7LSHMxrCl02gjdtDMwLSsesU263m0H0mSiWzxiRzaJjYR3TtIXWaZYn+CyRcSQwZaSVPDixzLQhKCeqZMf7JW5/Wa8GTnI/tuTZ7z83SW8flIBn+EiubBVK7wA816eOUqe8mgXdtnWWSXNHgW9uoRiS7NjFS1Nknual6x2GG4nTinNSLPGnt1wCPZIBDIjIRw3kUUj/HWYwNH3hpgNr1WOzaLQ5L/5lGVyFlXaH+lRjtCJVlm7J4K+4xHFF/cIKzSAW/WH7eRGFj4g0RZKL9PDOpL0KOHhrVXAVZPUim+62bGNebzDBzKYdOwBmmQQck060Ec6m7BLgASRvFrO8nQsEAbAAyIoAGRGByC85UgtOaS8+rSylMSR+aYOkbkMgkSHoztipRoZBeb6cfp0GTgCdl5aLC1ObbEnPb6EW0/AoUt/f/2fLtNYwZcuq5Q9lEh2oUydSUeaGXDwuF5jmu3PpvjrVaokrkV0KsNnRRPmqiTZCYMxasVppFkF4hJDFbclHe9BOUtx6FyCBOoGdJ0HEAkiMAEli1H3NSNNDWA5iWHyUH+P0qhQ+Jt1C8C3okxtOo27d0F4IJ7VpDmTVpYf/MakFWWu+Qu+GowQ0hcOK0Zifz0H0aZ1WIifpJ9Mu/JsJTiohH6VEx8IrPTFlsSmUX/lKf15wnQOVR0olyxKYEKEvY2UigDsrAacUzMu7am+9kD/KYRJT4f77tQWaFMcQB6OAxUx8pKSmW+UB7i1msTtzLykFJ20Aha0VshY8/swOpZPWJz17zf+MdIP71R6+D61ng/trJJ6P9pJQrDrvoHyq/EdDBLQZYLbZGeiBJJ/Qlt8BYOKu/yjkBBwH7qvF8JflYBxKdMOgrtlHv/RqRHD7hmxA7fSaX+JxFim2Z80Qte10HWT3iMRw8aIo29uKJB1RavVVBw0nnfOkgUmy31KfPSHmn1GpX02OI2SxedrxZIfM0+C/OVdTlemWnRsTuSKWRIa7ZJlE5/nwn7VIdurJ1ABKg31yNBXOTkZNZ/30zC+wndI0U3RxxOTFEIAeFVosoDP4+0PHrTrGO1aUzyD57hWurqjXaL4y3AmPbgEv+30jOvIfs5hpW8J/cKQcpNgnnddsBDh40bYDygxw4eID4sX8lGB73J2eO8ZvD7lv0FAY9UgWcHC3lh21WRbCfZI+j12SmZ5Ju5fACdlJ5w3z8uun+pcwErJEUMgpXf75yqHA/VswDLlA0jOBQtuZFkjJXN3iol8nf1PYb6KKAxx4QvVbEgrXLsRCOD7EMMGkR6GQQZnfibMftQDV8NQ5GyGvmLFRUN0rs8YHj9Zm3xqvwf3iTIRAHyeI5MzUuVYVp14farDn9e8nETi8myksb+zAQQYY3SJ0zfVTBF1pkpZRlKMNsyBamYNYExOIkAbZcGjmSdncgKi2MgNLjx/ghLuu5qIIQIUr1Kmsguyzr2g5mIHaPeB3F75vh0/5Mxz9OyEoU5BDb+XbALLqEdv5MtkrrDYpyoaUOOussUmtnB8u5e+c3iQnIiBOW46GTvpK+PVxccDF/nESLuxZjnfD5BWOK01Fa2gqElNGDb/OrDX1Wv/ZDUVm8ZY2VmG/kqET3x6fd1U72wa/uMcjxOpw/7V3EBCboFjLpL3yG+uq5orHLRc8cj+KkNkWM88gYRYtkl3P8/PUd6VxUg9SkqM4AjFIjNAszf1xIggmRg+9f6Eq3f+oRmvZVRHh3tLvI7zwdyvc1Mg/hz0/T+syvpNTjVbPXMBIYg2fm+yaSne4+yILgOpJPuruei3jp2pQTuy0HNsKnLr1WCzueOAo2pDuhBFKoiW983FhCg8PSr2YzauYXR3C/zNuctL4ERLI7b+tEM2zZ9FMNXxii6lHPbxLhhDg7OwG9xyiJK226VYl/JfdMsaL86t8Lu8MY4ooIzfDP57P+Aw0a/9L092Ih9R7kWB+CkGxmLAxAfpQNLyyVcx3Jl5vNmRuP1Ou4myPLNtq8ueL8SMcFK+ZhMWBerZ733+btlB2acd3tIzwPDPy7Wa+Jgk9rLfNucOm8S7NmoaBGAQjOjAVIhdOaHfMBgoWHKMEUltPhX5+OFRmEGRuLXIabvI2NOrSbtRc283ySZLSUkQ5e5hnEdPYuKB4xm4zgHyEtYGVuxL+dtZOGV6weBP0a3SMNBRmrkuY9X7bwW7e/LvgEkGYhHYdlDjdOwPG5SioESclw5Uo/0LXYEh0I3RlbKoVh2nG1nimtH+3ns+av878sKUC48z3f/gIRerri2Ag10JQm0sDOAdBbIeEWx0UNebnb6xDx/KiPBRrhOjmsmqy/qLNCOhdBeYrqYX02MTqUp5VWQPhXgtkQVE+LTujvXYv9fYXZX0ZFO1hAF6n2MBPfbBHKYhdANa+xt0NUEIvu+7dtoPAiZ+/7IsR4gJzouklTLFe0QJUwT0D1ErAr+rp0ZwBTplGEhMu/5l29RuHfCTYIUjfWTSsQnLW9IZbiUi4ADs3eczotp8x7d2v6KwLh9N1psvVeKKKUjat32q0t4ierLs+EIVRwMUArkssZ6KvWvUbDjVN2alD+zFy0K4bhKAlX2Jxe5H9YG7HFHPK7iJCPQ2h6WaJLcxDXQtROsCbAaGeeMgnsVM4r2IayROwom7ndjdoNeT8yJXVVe/twm+YCg3BHsempT+cgb4AwgIFKo8fzAJiYwLhw8aPwrtgrMOJW4Y/DTF+UYIK/pNLboJZUJsjnkL2vuIWqCQqxc51jqy7ORZxjvzmI/c9i8LndvX3QjOu8XEITZ+n3e328q3xphReDBpme2hvnwCglgjiWo29J5GQRTC+itseMDfFHdjYKgv3yKEkPgZlaBwLW9KVRMzHphXvV6WQ6Jq/ctNp/Y05RvEOO2QAWnoBS9HuSGAodc8USRIT0JyjN419qETJPFlJ/q01puXRzQqA49ticCGWu1hOKKBxSNtvEF5344ARbFUZXZKe6bnFVn9qrlylZIQPgLPEIqD1sUE2KZzGKHWYCP6TuUmE8txkvsWtbmmKiySoONJX0Jn8xDh69m7pMG9IZq5vtExVXtJznMElWQp7+iTKRj75q7f04QzSmg2ozfP+MfEXJos3fGAY3lO0sF6nDQ4fqSqNL2hWABwMNbpw2ZPG8Eo84azhlZQ30X4TZUZXV7o3UAnG1t2cwFZeKBy3gkaEWGbsMcaP+qpEAJ9sP2pzVZXvpRCHXHhO2ul4InVVh5bpoGTL/yrvtJ/Z7+MSxQhVq4hZjhIDD8br5fGE4lcxUvTP/c6ld5jIjKdp68T7U+sQYneasxRNzfCacLIaF18KbYaJED1/y2gKZhRug/mOrXc2D+siDItxOB0W8opEOo7d9yEgW2l729bfsMa7icAuyCnGze3KQGL5tShC1kC4zBgFDll5kAjHD4WGyD/g87D8dOV5CMjFWZxSR5Aik1opnWZTn8cF6+l/xCw8rTW+j5Oxv3k4+LgM7sZpI1hBS9pUI3JVhropBn78lPyo7cn4rW65D7q0EIwIBdjiKGZbBo4n9c/K6Xb9uDqp430QZL5IBqDNFQ8/n2uOv8fGTGPQVGDOD+qfjawq/DHAsaEJYP5mdR9kmPNLwP6SWlOPBFJJdXXXgz9J095Qmt0lvdxNm2zJ335rLNDJljmsYO4ABBmVgxdNhOHzID17OxZ/7tdwGTmX7XVM7xf/PsFtkXjk1qFVNWwtpzUxzfBndY8txgsjJT3kTVSpj+Btur7TgedRzO0kLZ8BbxmsiJ0Hw407Ha/Qa7DHtIqa4Hwkov1G5ZYWCClgG48tEX+RLixoWUJScKJk/fCgCGuvY9cps2vmk6FDkoo6WclKujsS3CPz/miLySXORg3Hu1TKn+w4n8DM+vByD7mGIXKtsDzggm2/VxJOR2biwxUROn3ypqBtpWpQhEumu7LVRCqe38/pJzGrXMhVuZRjYJ7iBVS4uJckoRNQ2+pFLBs6tG/CB28muXZm8GrfFCT8dh8BQLnd069pbnnDLXQ/UUMLv4OCFmqti1jkEWHfvjqP8M37syVS/f9flZ2SGNSuO7TK4HwQYtfhonpUPHSff+PjPe6evHh0XArV+6NLTpcT08eC+oszk4iyz96mM+AG7J0tJm40XhcbHwllzhNTEbyR53wd6mMHvHJqdQP3cqP4n8w67XHKJw8KtJbGIxxWDrngbthcLC1HmEJTz00pQsKDAkuiE85X2rkO6z9rxZKgqb/AfgkqiIRXgeHUBGZg7R/WEQvttBezIbue9TbeRuuWXnNQl0hlTJI7LDzNall1sCoCluvRjHWNILiIY1+36k9LECHCglB8Zflj4oa9Yo8OuoB4b9b8JMlQAIA0BY9msAz0VXLEaGLGQ6Gu5eaw8tGzJt7h/i8Xj9DM/OHjUfUHqo/EbkN5cIo/xq1UqFMOuW+mZ3ZzNdUbeyeFqTJ58URhnwDCH9j6CywICDHdCjk8jQwhCwVzs7ChrAFNQT6UbKBDsWDFVKrYfT7u2ORtPpP1V3kWeCTrAssVOpZY5NUeM4Puek+8Adu4jk50Bce+Ym59/mVXXPZA/Gkb7hVrbxbqt7UvpaBaBC9JMZ6VIuzksv9PWeDX1b9dwfuMP83KONkQJh8PmiV7IgZab2kUSEPXAvex8NVmTqRIypglFZOuYQkWpC8BhBKaoHVTQ5wr4FifdVSiuSUmIV7ClZRsZEPWyTTWrDkSDu+MtWSIniqIvIs19F4A7ER6O/6GYRjl2z97NS+Uk4ZWocTubIVp+fdPwqeYmtOI75sPhb3A2GpDz0zeLlp5qY2HTWcs5Zj6QMGu9yWGti2Q5FzAiSWYDpkqduI5eO/+MuTozkCmnPK5RTQpkw/7C+igWDa58C19dT0p6j/Pbxt+zOt6lLJcacydlrlavm4BUS5mjB2BMskUvuKznU3onBWA2cx6y3AXPVOkq4L86xUAARR7JKQza4AElOGyItsOuQS9YY1pjyzniA/41KXnU0r+9GN0F2XeZWDD5lCUV/MMY1UMAXSEMlACJh+1Roci4bRPUAA5474UHvYaqj8aG0elZMBFlmuiBq4UnxmDA5jtC5sHhegPwe0vOnFwjMbXaEumqZrNCGaUI67I64dio2li17shv11FNPaXqgkBH6yM9sH4BiCQymuVoaHeFRRHlv2cJ2z779nDzMFPYAvf51AN2I0R5/SgW6cSXcbzQ06Yg38ZDgcR5uhQ1GnoZGi450zzPUYO6TbBUxSTUiDysJ0daXlEQtFLoZ6VdOsgnFJWig1Bkps7IeQ75Q6Ct6Pg5PTa9PSs9+cXNdvMyk+uXQXA0gRHAe//NFFSJc6Fbcx7GBHR/6lpOPn9MtbiX/OTJhVfO854Jn11dWelw+dKzHz7CqKNdETBqDLD3nESDiG7ZMFtAnaj4r+a5SCweoN1Y/aiGffDLNP9wDnlNjq3jzjLBGLL9WEc91whg9h56UX8lXu7efv4QFOGaCGDVTHT4JnpaSuuMiCqxlhC1upm64UXhYqEr2MGP5eMYzoAYvmGjQNy8Ca17X7rAoIKyKJ5BDJpQbhwRK3OPX+3266sojm1XOlMzce3Fheq6No1Yx2daJcBikmf5b95/piZ6C7umibq2bdiQE2xCe1FtmryAhftOgXvAB5VoqEQfJYBgdCQjazZm9rXN4mHbUvLbXz6b0yCUJdB02BjFLSaz+xhS3GIkRV8NXkIU4j+r/qLzGqHzA/eB54Eib3MNaKcPT/pyC8mcUts4FPnIFNeELN+W97wIdaOX9WWO3+BZ8EVdEZCfZ0jt7jATDabxr8pjEinu3NPx++TBQ3Migr9uX8LvAlCuUC/jJk/Yjt3S3N3PnkLmWxHuTY42DTQI4z3HMtYwhYqAiN/G7vV4vsnL6Z9w5g7znV77FBcL7JXZhzSeKRBGQAI70ZLBYguUj+ftwBMsN4XX/WhFUcCANmVcfGq3y/eZ5hghcu/+IAsoo8JvGTkJ24Tr3fDrfUkNfcVeR/QG4h2WuTipwG2KOWcmEe4WL1nJOVmfSd9pakPxPGcI0ryPsLEdxNVfJGjPD41CEtYWhF71zDHa27UZ24tRhGr24E0NmeeEs8KSG0jnvWhY48mycHHNYZKbrK0i83VkViClNRyrbqlj/UDRGQVE6ThHabUVpEOuUb+Wv70CiXEhq93AOTGop/pZ/nrgJjJTgrzVEXkA7JVv8QPd7LUl0GtyEZqxTmndH2MfJwPyRfdI3Y526hBzlC+0/y+P65buwD4bgc7WDi+HPRprta5dx55i6WcGMDuJzFa6r6f+0AoFwJDCNCtTVcb4ENKS37NaAWZK9S01aglTiBdBE2NyNk+Xe9FeUS+LRTEiHV87LhaMdvMNHqMl7HR8Y1rKvQcpTtMkwAvfh2fYTFhAqt9oX3Py/T8csCZTYZi/okaPp3r4pF4BckgZVLc7+7YInsO56TB+4f+7+8gjHSmWu50Cfw2PCdcy121XnSP3T44Cjp4FIPYt06bYIqrV7Rn1WVJcL4EBfDJyjupB2qopGtGIU6ujueKR3NWGQfJYvKzx/TlandcpRDwOJaaWPNlNvje/+TQO+H4XHd53+DLVESrtJfhaE0P4lDiVfFK2OZUuvvZPzljFgbH3SwrU565gVhwpehWHQCaAEhv9/bgYJg355c5DlcIPSAuB3L8fCWP6byUV+fanwmFvmeK+KCeT9pPMwfNsG1shm07txYwWK7IgOc8ugRVIypzS6MUHjcY8fBd7pBLfRef3G9UB2l6dvGX0yXnx+CIg3MKOU+t8dUxwPuKhegD//8RfP5RhNbUAUd9FZvY64vvQbmqL3To+aiDd4+miZCZHqm+Wd6M43LWJkXh+LuT/Tfk7MaphSXrgVrqfFAoL2rUVxjC18CbFydB3MEtCOjivh0I94RFhIJgGnfCkwIff7gJ7QB88D0tgKMG5fRk+MHbcwFwfyS8lC/UYgpMZP2UVSoCDUZAXqBv4XhQ4bX6/pRVLQPjbZ5UDWoDJq8rin2Ky130EXpPyt0ZRE5YWFH92IpX0mXR9xNTFt7v5pSamHLLn++26Vxqefueb11gOP3TgHuaPBVLXsmta2Xykgw6U0Aw9TVw1kNGAgy2V5+ChHo7yt00cgAOSh8u+E71p2yAi/wMu+A9dkpMUpxaqC1dkBfci+Iwnw++NuPw5HTUKx9n7RQHPX3Ik6EL8w5hYiFGqGvOjeSpAOnrfpOF0VLcPF+Rxkrg3bAgzdRDBNTRjY6OjI1jT/NxgJKGD7YrO3qhSBjlbpVUICI5p9FkwP9cGxHt2vBlHrBQFNRl1dZ1VfZe0/KEMaMvXwdJxucwcSeUAu8FQq/lZJkvb0nh/0j/Rg31qUh31yh8HLZBJZd0erCcATkoiI+f+RPMt1SUM8klHnxQNVk6kd/rw7+OeR9wbR053vlZmtERdJUl1crxyMQxkQcy+Unztl1S1hv44n7JvePy2i92qZeM/VH/RXZOTKlfFPuG88G98L4T/aavHce5wgwQ5dnsVq392KKmxuSKKPvK53ZwVuCMlzHJ40ctWtk8LO51z2i4RByUMOIvJUQX9yttilR4G9uAr1t//YiU6s0Xgl5oMoKf8RLGD8xvTJygsFKgUCdkcYvSt+TQK5gAAAA';
  function invoiceHTMLA4Share(sale) {
    var html = invoiceHTMLA4(sale);
    html = html.replace('<style>', '<style>.a4t-logo{width:22mm!important}.a4t-name{font-size:1.25em}.a4t-table td{padding:2mm 1.4mm}.a4t-row{font-size:1.1em}');
    html = html.replace('@page{size:A4;margin:10mm}', '');
    /* أي صورة بمسار نسبي تتحوّل للنسخة المدفونة */
    html = html.replace(/src="(?!data:)[^"]*"/g, 'src="' + LOGO_DATA + '"');
    /* ومفيش روابط أو ستايل خارجي */
    html = html.replace(/<link[^>]*>/gi, '').replace(/@import[^;]*;/gi, '');
    /* 117: مستند كامل بعرض الورقة 718 بكسل (190mm). من غير ده الـWebView بيفترض
       عرض 980 ويصغّر الورقة، والرسم بيطلع بمقاس غلط. */
    return '<!DOCTYPE html><html dir="rtl"><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=' + invCssW() + '">' +
      '<style>html,body{margin:0;padding:0;background:#fff}</style></head>' +
      '<body>' + html + '</body></html>';
  }
  function invoiceHTML(sale, printerId, copyLabel) {
    var p = paperKey(paperOf('invoice', printerId));
    if (p === '58') return invoiceHTML58(sale, printerId, copyLabel);
    if (p === '80') return invoiceHTML80(sale, printerId, copyLabel);
    return invoiceHTMLA4(sale, printerId, copyLabel);
  }
  function payBlockHTML(sale) {
    var cur = S.settings.currency || 'ج.م';
    var m = payMethod(sale.payment);
    var cr = saleCreditNet(sale), paid = salePaid(sale), rt = saleReturns(sale).total;
    var out = '<div style="text-align:center;font-size:11px;margin-top:8px">طريقة الدفع: ' + esc(m.name) + '</div>';
    if (cr > 0) {
      out += '<div style="text-align:center;font-size:11px">مدفوع: ' + money(paid) + ' ' + cur + ' — الباقي على الحساب: ' + money(cr) + ' ' + cur + '</div>';
    } else if (rt > 0) {
      out += '<div style="text-align:center;font-size:11px">مرتجع: ' + money(rt) + ' ' + cur + ' — الباقي على الحساب: 0 ' + cur + '</div>';
    }
    if (m.wallet) {
      out += '<div style="text-align:center;font-size:12px;margin-top:6px;border:1px dashed #999;padding:5px">للتحويل على ' + esc(m.name) + ': <b style="font-size:15px;letter-spacing:1px">' + esc(m.wallet) + '</b></div>';
    }
    return out;
  }

  /* ---------- receipt and payment vouchers ---------- */
  function addVoucher(v){
    if(!unlocked()||transactionBusy||!v||(v.kind!=='in'&&v.kind!=='out')||!can(v.kind==='in'?'voucherIn':'voucherOut'))return Promise.resolve(null);
    var amount=Math.round(Number(v.amount)*100)/100, party=String(v.party||'').trim();
    if(!party||!(amount>0)||!Number.isFinite(amount)){toast('اكتب الاسم ومبلغ أكبر من صفر.');return Promise.resolve(null);}
    var next=Object.assign({},S.seq), d=new Date(), stamp=String(d.getFullYear()).slice(2)+pad(d.getMonth()+1);
    var k=v.kind==='in'?'voucherIn':'voucherOut', n=next[k]||1;
    var no=v.no||((v.kind==='in'?'RC':'PV')+stamp+'-'+String(n).padStart(4,'0'));
    if(!v.no)next[k]=n+1;
    var cust='', customers=S.customers, customer=null;
    if(v.kind==='in'){
      customer=v.customerId?customers.find(function(c){return c.id===v.customerId;}):customers.find(function(c){return c.name===party;});
      if(v.customerId&&!customer){toast('العميل مش موجود.');return Promise.resolve(null);}
      /* السند لازم يتسجل على عميل موجود: اسم حر من غير سجل بيعمل كشف حساب مش متطابق مع الرصيد */
      if(!customer){toast('مفيش عميل بالاسم ده. اختار عميل موجود أو سجّله من شاشة العملاء الأول.');return Promise.resolve(null);}
      cust=customer.id;
    }
    var doc={id:'v'+uid(12),no:no,kind:v.kind,date:v.date||todayISO(),ts:Date.now(),amount:amount,payment:v.payment||'cash',party:party,customerId:cust,ref:String(v.ref||'').trim(),note:String(v.note||'').trim(),by:v.by||currentUserName(),corrects:v.corrects||null,correctionOf:String(v.correctionOf||'')};
    var entries=[[K.seq,next]];if(customers!==S.customers)entries.push([K.customers,customers]);appendBook(entries,'vouchers',[doc]);
    return bookTxn(entries,function(){S.seq=next;S.customers=customers;S.vouchers.push(doc);return doc;},'السند ما اتحفظش.');
  }
  function voucherBalance(v) {
    if (v.kind === 'in' && v.customerId) return customerOwed(v.customerId);
    if (v.kind === 'out') return supplierOwed(v.party);
    return null;
  }
  function voucherHTML(v, printerId) {
    var s = S.settings, cur = s.currency || 'ج.م';
    var m = payMethod(v.payment);
    var bal = voucherBalance(v);
    var title = v.kind === 'in' ? 'مقبوضات' : 'سند صرف';
    var line2 = v.kind === 'in' ? 'استلمنا من السيد/ ' : 'دفعنا إلى السيد/ ';
    return '<div class="' + paperClass(paperOf('invoice', printerId)) + '">' + shopHead() +
      '<div style="text-align:center;font-size:16px;font-weight:700;margin:4px 0">' + title + '</div>' +
      '<div style="display:flex;justify-content:space-between;font-size:12px"><span>رقم: ' + esc(v.no) + '</span><span>' + fmtDate(v.date) + ' ' + fmtTime(v.ts) + '</span></div>' +
      '<div style="font-size:13px;margin-top:8px">' + line2 + '<b>' + esc(v.party || '—') + '</b></div>' +
      '<div style="font-size:13px;margin-top:4px">مبلغ وقدره: <b>' + money(v.amount) + ' ' + cur + '</b></div>' +
      '<div style="font-size:12px;margin-top:4px">طريقة الدفع: ' + esc(m.name) + (m.wallet ? ' — ' + esc(m.wallet) : '') + '</div>' +
      (v.ref ? '<div style="font-size:12px;margin-top:2px">بخصوص: ' + esc(v.ref) + '</div>' : '') +
      (bal != null ? '<div style="font-size:12px;margin-top:6px">الرصيد المتبقي: <b>' + money(bal) + ' ' + cur + '</b></div>' : '') +
      (v.note ? '<div style="font-size:11px;margin-top:4px">' + esc(v.note) + '</div>' : '') +
      '<div style="display:flex;justify-content:space-between;font-size:11px;margin-top:22px"><span>التوقيع: ..............</span><span>المستلم: ' + esc(v.by || s.shopName) + '</span></div>' +
      footerHTML() + '</div>';
  }
  function printVoucher(v, printerId) { printHTML(voucherHTML(v,printerId),printerId); }

  function labelsHTML(lines, copies, printerId) {
    var s = S.settings, cur = s.currency || 'ج.م';
    var n = Math.max(1, num(copies) || 1);
    var out = '<div class="' + paperClass(paperOf('label', printerId)) + '">';
    lines.forEach(function (l) {
      for (var i = 0; i < n; i++) {
        out += '<div class="label" style="margin-bottom:6px"><div style="font-size:11px;font-weight:800">' + esc(l.name) + '</div>' +
          '<div class="barcode-wrap"><canvas data-code="' + esc(l.barcode || '') + '" data-unit="2" data-height="40"></canvas></div>' +
          '<div style="font-size:11px;font-weight:800">' + money(l.price) + ' ' + cur + '</div>' +
          (l.model ? '<div style="font-size:9px">' + esc(l.model) + '</div>' : '') + '</div>';
      }
    });
    return out + '</div>';
  }
  function systemPrint(){
    try{
      if(window.Android){if(window.Android.printPage){window.Android.printPage();return true;}throw Error('bridge');}
      if(typeof window.print==='function'){window.print();return true;}
    }catch(e){}
    toast('الطباعة مش متاحة على الجهاز. المستند محفوظ.');return false;
  }
  /* ---------- ESC/POS raster: التخطيط كصورة نقطية ----------
     الطابعات الحرارية الرخيصة مالهاش خط عربي، فالفاتورة بتترسم صورة 1-bit
     وبتتبعت GS v 0. الرسم بيستخدم نفس HTML التخطيط، مش تخطيط تاني. */
  var RASTER_CSS = 'body,div{box-sizing:border-box}*{margin:0;padding:0}' +
    '.p58{font-size:11px;line-height:1.5;color:#000;width:100%}' +
    '.p58-head{text-align:center}.p58-shop{font-size:14px;font-weight:800}.p58-sm{font-size:10px}' +
    '.p58-hr{border-top:1px dashed #000;margin:4px 0}' +
    '.p58-row{display:flex;justify-content:space-between;gap:6px;font-size:11px}' +
    '.p58-item{margin:3px 0}.p58-nm{font-weight:800;font-size:11px}' +
    '.p58-grand{display:flex;justify-content:space-between;border-top:1px solid #000;border-bottom:1px solid #000;padding:3px 0;margin:4px 0;font-size:13px;font-weight:800}' +
    '.p58-bal-row,.p58-bal-row span,.p58-bal-row b{font-size:10.5px}' +
    '.p58-bal-row{display:flex;justify-content:space-between;padding:1px 0}' +
    '.p58-type,.p58-return,.p58-thanks{text-align:center;font-size:10px;font-weight:700;margin-top:3px}' +
    '.p58-cust{font-size:10.5px}.p58-logo{display:none}';
  function escposBitmap(html, dotWidth) {
    var w = dotWidth || 384;
    /* الصور مش بتتحمل جوه SVG data-url، والطابعة الحرارية مش هتطبع لوجو ملون أصلاً */
    html = String(html || '').replace(/<img[^>]*>/gi, '');
    html = '<style>' + RASTER_CSS + '</style>' + html;
    var svg = '<svg xmlns="http://www.w3.org/2000/svg" width="' + w + '" height="2000"><foreignObject width="' + w + '" height="2000">' +
      '<div xmlns="http://www.w3.org/1999/xhtml" style="width:' + w + 'px;box-sizing:border-box;padding:0 ' + (dotWidth === 576 ? 14 : 10) + 'px;background:#fff;color:#000;font-family:Cairo,sans-serif;direction:rtl;overflow-wrap:break-word;word-break:break-word">' + html + '</div>' +
      '</foreignObject></svg>';
    return new Promise(function (resolve, reject) {
      var img = new Image();
      img.onload = function () {
        try {
          var h = img.naturalHeight || 1000;
          var cv = document.createElement('canvas');
          cv.width = w; cv.height = h;
          var cx = cv.getContext('2d');
          cx.fillStyle = '#fff'; cx.fillRect(0, 0, w, h);
          cx.drawImage(img, 0, 0, w, h);
          resolve({ canvas: cv, width: w, height: h });
        } catch (e) { reject(e); }
      };
      img.onerror = function (e) { reject(e); };
      img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
    });
  }
  /* اللوجو على الرول: بيتحول أبيض/أسود بتنقيط Floyd–Steinberg،
     لأن لوجو غامق على 1-bit بيطلع بقعة سودا لو اتحول بالعتبة بس. */
  function ditherLogo(img, targetW, cropBottom) {
    /* الشعار الجديد سطر تحته tagline؛ على 384 دوت الـtagline بيبقى طين، فبنقص آخره
       في نسخة الرول ونسيب الاسم. الصورة الأصلية زي ما هي في A4. */
    var crop = cropBottom == null ? 0.145 : cropBottom;
    var srcH = Math.round(img.naturalHeight * (1 - crop));
    var ratio = srcH / img.naturalWidth;
    var w = Math.round(targetW), h = Math.round(targetW * ratio);
    var cv = document.createElement('canvas');
    cv.width = w; cv.height = h;
    var cx = cv.getContext('2d');
    cx.fillStyle = '#fff'; cx.fillRect(0, 0, w, h);
    cx.drawImage(img, 0, 0, img.naturalWidth, srcH, 0, 0, w, h);
    var im = cx.getImageData(0, 0, w, h), d = im.data;
    var g = new Float32Array(w * h);
    for (var i = 0; i < w * h; i++) {
      var a = d[i * 4 + 3] / 255;
      var luma = 0.299 * d[i * 4] + 0.587 * d[i * 4 + 1] + 0.114 * d[i * 4 + 2];
      g[i] = 255 - (255 - luma) * a; /* الشفاف يبقى أبيض */
    }
    for (var y = 0; y < h; y++) {
      for (var x = 0; x < w; x++) {
        var idx = y * w + x, oldp = g[idx], newp = oldp < 128 ? 0 : 255, err = oldp - newp;
        g[idx] = newp;
        if (x + 1 < w) g[idx + 1] += err * 7 / 16;
        if (y + 1 < h) {
          if (x > 0) g[idx + w - 1] += err * 3 / 16;
          g[idx + w] += err * 5 / 16;
          if (x + 1 < w) g[idx + w + 1] += err * 1 / 16;
        }
      }
    }
    var out = cx.createImageData(w, h);
    for (var k = 0; k < w * h; k++) {
      var v = g[k] < 128 ? 0 : 255;
      out.data[k * 4] = v; out.data[k * 4 + 1] = v; out.data[k * 4 + 2] = v; out.data[k * 4 + 3] = 255;
    }
    cx.putImageData(out, 0, 0);
    return cv;
  }
  function escposBytes(cv) {
    var w = cv.width, h = cv.height, cx = cv.getContext('2d');
    var px = cx.getImageData(0, 0, w, h).data;
    var bytesPerRow = Math.ceil(w / 8);
    var rows = [];
    for (var y = 0; y < h; y++) {
      var row = new Uint8Array(bytesPerRow), any = false;
      for (var x = 0; x < w; x++) {
        var i = (y * w + x) * 4;
        var luma = 0.299 * px[i] + 0.587 * px[i + 1] + 0.114 * px[i + 2];
        var a = px[i + 3] / 255;
        var dark = a > 0.5 && luma < 140;
        if (dark) { row[x >> 3] |= (0x80 >> (x & 7)); any = true; }
      }
      if (any) rows.push(row);
    }
    /* GS v 0 bands: كل band أقصى 256 سطر عشان ما نتجاوزش buffer الطابعة */
    var out = [], band = 256, total = rows.length;
    for (var start = 0; start < total; start += band) {
      var n = Math.min(band, total - start);
      out.push(0x1d, 0x76, 0x30, 0x00, bytesPerRow & 0xff, (bytesPerRow >> 8) & 0xff, n & 0xff, (n >> 8) & 0xff);
      for (var r = 0; r < n; r++) out.push.apply(out, rows[start + r]);
    }
    out.push(0x0a, 0x0a, 0x0a);
    return { bytes: new Uint8Array(out), bytesPerRow: bytesPerRow, rows: total, bands: Math.ceil(total / band) };
  }
  function printRaster(sale, paper, address) {
    var w = paper === '80' ? 576 : 384;
    var html = paper === '80' ? invoiceHTML80(sale, 'system', '') : invoiceHTML58(sale, 'system', '');
    return escposBitmap(html, w).then(function (bmp) {
      var withLogo = S.settings.thermalLogo !== false;
      if (withLogo && pLogoSrc()) {
        try {
          var img = new Image();
          img.src = pLogoSrc();
          if (img.complete && img.naturalWidth) {
            var lg = ditherLogo(img, w === 576 ? 264 : 176);
            var pad = 8, top = 8;
            var cv = document.createElement('canvas');
            cv.width = w; cv.height = top + lg.height + pad + bmp.canvas.height;
            var cx = cv.getContext('2d');
            cx.fillStyle = '#fff'; cx.fillRect(0, 0, cv.width, cv.height);
            cx.drawImage(lg, Math.round((w - lg.width) / 2), top);
            cx.drawImage(bmp.canvas, 0, top + lg.height + pad);
            bmp = { canvas: cv, width: w, height: cv.height };
          }
        } catch (e) { }
      }
      var enc = escposBytes(bmp.canvas);
      if (window.Android && window.Android.btPrintRaster) {
        window.Android.btPrintRaster(Array.prototype.slice.call(enc.bytes), address || S.settings.btAddress || '');
        return { sent: true, bytes: enc.bytes.length, rows: enc.rows, bands: enc.bands, width: w };
      }
      return { sent: false, bytes: enc.bytes.length, rows: enc.rows, bands: enc.bands, width: w, canvas: bmp.canvas };
    });
  }
  /* 119: مقاس الورق بالمليمتر من الطابعة نفسها، مش من رقم تاني */
  function paperMmOf(paper) {
    if (paper === '80') return 80;
    if (paper === '58' || paper === '58x40') return 58;
    if (paper === '40x30') return 40;
    return 0;                       /* A4 أو غيره: مش حراري */
  }
  function printHTML(html, printerId){
    if(!can('print'))return false;
    var area=document.getElementById('printArea');area.innerHTML=html;
    area.querySelectorAll('canvas[data-code]').forEach(function(cv){drawBarcode(cv,cv.getAttribute('data-code'),{height:Number(cv.getAttribute('data-height')||40),unit:Number(cv.getAttribute('data-unit')||2)});});
    setTimeout(function(){
      var p = printerById(printerId) || defaultPrinter('invoice');
      var mm = p ? paperMmOf(p.paper) : paperMmOf(S.settings.invoicePaper);
      var kick = invOn('invDrawer', 0), cut = invOn('invCut', 1);
      /* الحراري بيمشي على مسار واحد: بلوتوث أو USB أو شبكة، من بطاقة الطابعة */
      if (printerId !== 'system' && mm > 0 && window.Android && window.Android.printerPrint) {
        var target = p ? (p.conn === 'usb' ? 'usb'
                        : p.conn === 'network' ? ('net:' + String(p.addr || '').trim())
                        : ('bt:' + String(p.addr || S.settings.btAddress || '').trim())) : ('bt:' + String(S.settings.btAddress || '').trim());
        if (target !== 'bt:' && target !== 'net:') {
          try { window.Android.printerPrint(btReceiptHTML(area.innerHTML), target, mm, kick, cut); return; } catch (e) { }
        }
      }
      /* المسار القديم: بلوتوث واحد محفوظ في الإعدادات */
      if (printerId !== 'system' && S.settings.btAddress && window.Android && window.Android.btPrint) {
        try{if(window.Android.btPrint(btReceiptHTML(area.innerHTML),S.settings.btAddress,Number(S.settings.btPaper)||58));return;}catch(e){}
      }
      if(printerId!=='system' && mm>0 && window.__onBtPrint)window.__onBtPrint('الطابعة مش متظبطة — اختار طابعة من شاشة الطابعات. المستند محفوظ.');
      else systemPrint();
    },120);return true;
  }
  /* the thermal printer gets the same receipt as a picture, because cheap
     printers have no Arabic font of their own */
  var BT_CSS = 'body{font-family:sans-serif;color:#000;background:#fff;margin:0;padding:6px;font-size:12px}' +
    'table{width:100%;border-collapse:collapse;font-size:11.5px}td,th{padding:2px 0;text-align:right}' +
    'img{max-width:100%}h1,h2,h3,h4{margin:3px 0;font-size:14px}' +
    '.print-head,.inv-head{text-align:center}.print-total,.totals,.tot{border-top:1px dashed #000;padding-top:3px;margin-top:3px}' +
    '.row,.r{display:flex;justify-content:space-between;gap:8px}.b{font-weight:700}' +
    '.muted,.sub,.note{color:#000;font-size:10.5px}hr{border:0;border-top:1px dashed #000;margin:4px 0}' +
    '.copy-label{text-align:center;font-weight:700;font-size:10px;margin:2px 0}' +
    '.page-break,.brk{page-break-after:always;break-after:page}';

  function btReceiptHTML(html) {
    var tmp = document.createElement('div');
    tmp.innerHTML = html;
    tmp.querySelectorAll('canvas[data-code]').forEach(function (cv) {
      try {
        var img = document.createElement('img');
        img.setAttribute('src', cv.toDataURL('image/png'));
        img.style.width = Math.round(cv.width) + 'px';
        cv.parentNode.replaceChild(img, cv);
      } catch (e) { }
    });
    return '<html dir="rtl"><head><meta charset="utf-8"><style>' + BT_CSS + '</style></head><body>' + tmp.innerHTML + '</body></html>';
  }
  function invoiceCopiesHTML(sale, printerId, copies) {
    var n = Math.max(1, num(copies) || 1), out = '';
    for (var i = 0; i < n; i++) {
      var label = n === 2 ? (i === 0 ? 'نسخة العميل' : 'نسخة المحل') : (n > 2 ? 'نسخة ' + (i + 1) : '');
      out += invoiceHTML(sale, printerId, label);
      if (i < n - 1) out += '<div style="page-break-after:always;break-after:page;height:0"></div>';
    }
    return out;
  }
  function printInvoice(sale, printerId) { applyPaperCSS(paperOf('invoice', printerId)); printHTML(invoiceCopiesHTML(sale,printerId,S.settings.invoiceCopies||1),printerId); }
  function printInvoiceCopies(sale, printerId, n) { applyPaperCSS(paperOf('invoice', printerId)); printHTML(invoiceCopiesHTML(sale,printerId,n||2),printerId); }
  function invoiceText(sale) {
    var s = S.settings, cur = s.currency || 'ج.م';
    var m = payMethod(sale.payment);
    var out = (s.shopName || 'سوفت دريمز') + (s.phone ? ' — ' + s.phone : '') + '\n' +
      'فاتورة ' + sale.no + ' — ' + fmtDate(sale.date) + ' ' + fmtTime(sale.ts) + '\n';
    if (sale.customer) out += 'العميل: ' + sale.customer + '\n';
    out += '\n';
    (sale.lines || []).forEach(function (l) {
      out += l.name + ' × ' + l.qty + ' = ' + money(num(l.price) * num(l.qty)) + ' ' + cur + '\n';
    });
    if (num(sale.disc)) {
      out += '\nقبل الخصم: ' + money(num(sale.sub)) + ' ' + cur + '\n';
      out += 'خصم: - ' + money(num(sale.disc)) + ' ' + cur + '\n';
    }
    out += '\nالإجمالي: ' + money(sale.total) + ' ' + cur + '\n';
    out += 'طريقة الدفع: ' + m.name + '\n';
    var cr = saleCreditNet(sale), rt = saleReturns(sale).total;
    if (cr > 0) out += 'مدفوع: ' + money(salePaid(sale)) + ' — الباقي على الحساب: ' + money(cr) + ' ' + cur + '\n';
    else if (rt > 0) out += 'مرتجع على الفاتورة: ' + money(rt) + ' — الباقي على الحساب: 0 ' + cur + '\n';
    if (m.wallet) out += 'للتحويل على ' + m.name + ': ' + m.wallet + '\n';
    if (s.footer) out += '\n' + s.footer;
    return out;
  }
  var lastShareText='';
  function shareText(txt){
    lastShareText=String(txt||'');
    function refused(){if(window.__onShareRefused)window.__onShareRefused('text');else toast('المشاركة ما فتحتش. المستند محفوظ.');}
    try{
      if(window.Android){if(window.Android.shareText){window.Android.shareText(lastShareText);return true;}refused();return false;}
      if(navigator.share){navigator.share({text:lastShareText}).catch(function(e){if(!e||e.name!=='AbortError')refused();});return true;}
    }catch(e){}
    refused();return false;
  }
  function lastSharedText(){return lastShareText;}
  function shareInvoice(sale){return shareText(invoiceText(sale));}
  function printLabels(lines, printerId) { printHTML(labelsHTML(lines,S.settings.labelCopies,printerId),printerId); }
  function askPrinter(kind, cb) {
    var ps = S.settings.printers || [];
    if (!ps.length) { cb(null); return; }
    var list = ps.filter(function (p) { return p.kind === kind || p.kind === 'both'; });
    if (!list.length) list = ps;
    var def = defaultPrinter(kind);
    sheet({
      title: kind === 'label' ? 'طابعة الملصقات' : 'طابعة الفاتورة',
      text: def ? 'الافتراضي: ' + def.name + ' — ' + def.paper : 'اختار الطابعة',
      options: list.map(function (p) { return { label: p.name + ' — ' + p.paper, fn: function () { cb(p.id); } }; })
        .concat([{label:'طباعة أندرويد',fn:function(){cb('system');}}])
    });
  }

  /* ---------- toast / sheet ---------- */
  var tT = null;
  function toast(m) {
    var el = document.getElementById('toast'); if (!el) return;
    el.textContent = m; el.classList.add('show');
    clearTimeout(tT); tT = setTimeout(function () { el.classList.remove('show'); }, 2300);
  }
  function sheet(o) {
    var el = document.getElementById('sheet');
    var inp = o.input ? '<div class="field" style="margin-top:4px"><label>' + esc(o.input.label || '') + '</label>' +
      '<input autocomplete="off" id="sheetInput" type="' + esc(o.input.type || 'text') + '" inputmode="' + (o.input.type === 'number' ? 'decimal' : 'text') + '" value="' + esc(o.input.value == null ? '' : o.input.value) + '"></div>' : '';
    el.innerHTML = '<div class="sheet"><h3>' + esc(o.title) + '</h3>' + (o.text ? '<p>' + esc(o.text) + '</p>' : '') + (o.html || '') + inp +
      (o.options || []).map(function (x, i) { return '<button class="opt' + (x.kind ? ' ' + x.kind : '') + '" data-i="' + i + '">' + esc(x.label) + '</button>'; }).join('') +
      '<button class="btn btn-ghost btn-block" id="sheetCancel">إلغاء</button></div>';
    el.hidden = false;
    el.querySelectorAll('.opt').forEach(function (b) {
      b.addEventListener('click', function () {
        var x = o.options[Number(b.getAttribute('data-i'))];
        var si = document.getElementById('sheetInput');
        var val = si ? si.value : undefined;
        closeSheet();
        if (x && x.fn) x.fn(val);
      });
    });
    document.getElementById('sheetCancel').addEventListener('click', closeSheet);
    el.addEventListener('click', function (e) { if (e.target === el) closeSheet(); });
    if (o.wire) { try { o.wire(el); } catch (e) { } }
  }
  function closeSheet() { var el = document.getElementById('sheet'); el.hidden = true; el.innerHTML = ''; }

  /* ---------- import products from CSV / XLSX ---------- */
  var IMPORT_COLS = ['name', 'barcode', 'cost', 'price', 'qty'];

  function csvRows(text) {
    var rows = [], row = [], cur = '', q = false;
    text = String(text).replace(/^\uFEFF/, '');
    for (var i = 0; i < text.length; i++) {
      var ch = text[i];
      if (q) {
        if (ch === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; }
        else cur += ch;
      } else if (ch === '"') q = true;
      else if (ch === ',' || ch === ';') { row.push(cur); cur = ''; }
      else if (ch === '\n') { row.push(cur); rows.push(row); row = []; cur = ''; }
      else if (ch !== '\r') cur += ch;
    }
    if (cur !== '' || row.length) { row.push(cur); rows.push(row); }
    return rows.filter(function (r) { return r.join('').trim() !== ''; });
  }

  function xlsxRows(buf) {
    /* minimal xlsx reader: shared strings + first worksheet, via DecompressionStream */
    function u16(d, o) { return d.getUint16(o, true); }
    function u32(d, o) { return d.getUint32(o, true); }
    var dv = new DataView(buf), files = {};
    var eocd = -1;
    for (var i = buf.byteLength - 22; i >= 0 && i > buf.byteLength - 66000; i--) {
      if (u32(dv, i) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('not a zip');
    var n = u16(dv, eocd + 10), off = u32(dv, eocd + 16);
    for (var k = 0; k < n; k++) {
      if (u32(dv, off) !== 0x02014b50) break;
      var nameLen = u16(dv, off + 28), extraLen = u16(dv, off + 30), cmtLen = u16(dv, off + 32);
      var method = u16(dv, off + 10), csize = u32(dv, off + 20), lho = u32(dv, off + 42);
      var name = new TextDecoder('utf-8').decode(new Uint8Array(buf, off + 46, nameLen));
      var lNameLen = u16(dv, lho + 26), lExtra = u16(dv, lho + 28);
      var start = lho + 30 + lNameLen + lExtra;
      files[name] = { method: method, data: new Uint8Array(buf, start, csize) };
      off += 46 + nameLen + extraLen + cmtLen;
    }
    function inflate(entry) {
      if (entry.method === 0) return Promise.resolve(new TextDecoder('utf-8').decode(entry.data));
      if (!window.DecompressionStream) return Promise.reject(new Error('no inflate'));
      var ds = new DecompressionStream('deflate-raw');
      var stream = new Blob([entry.data]).stream().pipeThrough(ds);
      return new Response(stream).text();
    }
    var sheetName = Object.keys(files).filter(function (f) { return /^xl\/worksheets\/sheet\d+\.xml$/.test(f); }).sort()[0];
    var ssName = Object.keys(files).filter(function (f) { return f === 'xl/sharedStrings.xml'; })[0];
    if (!sheetName) return Promise.reject(new Error('no sheet'));
    return Promise.all([inflate(files[sheetName]), ssName ? inflate(files[ssName]) : Promise.resolve('')]).then(function (res) {
      var sheet = res[0], ss = res[1];
      var shared = [];
      if (ss) {
        var sm = ss.match(/<si[\s\S]*?<\/si>/g) || [];
        sm.forEach(function (si) {
          var t = (si.match(/<t[^>]*>([\s\S]*?)<\/t>/g) || []).map(function (x) { return x.replace(/<[^>]+>/g, ''); }).join('');
          shared.push(t.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>'));
        });
      }
      var rows = [];
      var rm = sheet.match(/<row[\s\S]*?<\/row>/g) || [];
      rm.forEach(function (rowXml) {
        var cells = [];
        var cm = rowXml.match(/<c[^>]*>[\s\S]*?<\/c>|<c[^>]*\/>/g) || [];
        cm.forEach(function (c) {
          var ref = (c.match(/r="([A-Z]+)\d+"/) || [])[1] || '';
          var col = 0;
          for (var i2 = 0; i2 < ref.length; i2++) col = col * 26 + (ref.charCodeAt(i2) - 64);
          col = col ? col - 1 : cells.length;
          var v = (c.match(/<v>([\s\S]*?)<\/v>/) || [])[1];
          var isStr = /t="s"/.test(c);
          var inline = (c.match(/<t[^>]*>([\s\S]*?)<\/t>/) || [])[1];
          var val = isStr && v != null ? (shared[Number(v)] || '') : (v != null ? v : (inline || ''));
          cells[col] = String(val).replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
        });
        if (cells.length) rows.push(cells);
      });
      return rows;
    });
  }

  /* Header matching for real exports, not just our template: Arabic or English,
     with or without the definite article, in any order, with columns we ignore. */
  function toAsciiDigits(v) {
    return String(v == null ? '' : v).replace(/[\u0660-\u0669]/g, function (d) {
      return String(d.charCodeAt(0) - 0x0660);
    }).replace(/[\u06F0-\u06F9]/g, function (d) {
      return String(d.charCodeAt(0) - 0x06F0);
    });
  }
  /* columns a real export carries that must never be mistaken for something else */
  var IGNORE_HEADERS = ['تاريخ الانتهاء', 'تاريخ الانتاج', 'سعر البيع 2', 'سعر البيع 3', 'سعر البيع 4',
    'العبوة الأعلى', 'عدد الوحدات في العبوة', 'الرقم الضريبي', 'كود الصنف', 'باركود العبوة'];
  function normHeader(v) {
    return String(v == null ? '' : v)
      .replace(/[\u064B-\u0652\u0670\u0640]/g, '')
      .replace(/[إأآا]/g, 'ا').replace(/[ىي]/g, 'ي').replace(/ة/g, 'ه')
      .replace(/[^\w\u0600-\u06FF0-9 ]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim().toLowerCase();
  }
  function parseNumLoose(v) {
    if (v == null) return 0;
    var s = String(v).trim();
    if (!s) return 0;
    s = s.replace(/[\u0660-\u0669]/g, function (d) { return String(d.charCodeAt(0) - 0x0660); })
      .replace(/[\u06F0-\u06F9]/g, function (d) { return String(d.charCodeAt(0) - 0x06F0); });
    var neg = /^\(.*\)$/.test(s);
    s = s.replace(/[^\d.,\-]/g, '').replace(/,/g, '');
    var n = parseFloat(s);
    if (isNaN(n)) return 0;
    return neg ? -n : n;
  }
  var FIELD_ALIASES = {
    name: ['اسم الصنف', 'اسم المنتج', 'الصنف', 'المنتج', 'اسم', 'البيان', 'name', 'product', 'product name', 'item', 'item name', 'goods'],
    barcode: ['الباركود', 'باركود', 'بار كود', 'كود الصنف', 'كود المنتج', 'الكود', 'كود', 'الرمز', 'barcode', 'bar code', 'code', 'item code', 'product code', 'sku', 'ean', 'upc'],
    cost: ['سعر الشراء', 'سعر التكلفة', 'التكلفة', 'تكلفة', 'الشراء', 'شراء', 'cost', 'cost price', 'buy price', 'purchase price', 'buy', 'unit cost'],
    price: ['سعر البيع', 'سعر البيع قطاعي', 'سعر القطاعي', 'البيع', 'بيع', 'السعر', 'سعر', 'price', 'sell price', 'retail price', 'sale price', 'unit price', 'selling price'],
    price2: ['سعر الجملة', 'الجملة', 'جملة', 'سعر الجمله', 'wholesale', 'wholesale price', 'trade price'],
    qty: ['الكمية', 'كمية', 'الرصيد', 'رصيد', 'المخزون', 'مخزون', 'الكمية المتاحة', 'المتاح', 'qty', 'quantity', 'stock', 'balance', 'on hand', 'qty on hand', 'in stock'],
    unit: ['الوحدة', 'وحدة', 'وحده القياس', 'unit', 'uom', 'unit of measure'],
    category: ['التصنيف', 'تصنيف', 'المجموعة', 'مجموعة', 'القسم', 'قسم', 'النوع', 'category', 'group', 'department', 'type', 'class'],
    minQty: ['حد التنبيه', 'الحد الأدنى', 'حد الطلب', 'أقل كمية', 'min qty', 'min', 'minimum', 'reorder', 'reorder level'],
    model: ['الموديل', 'موديل', 'الطراز', 'model', 'model no', 'model number'],
    date: ['التاريخ', 'تاريخ', 'تاريخ الإضافة', 'date', 'created', 'created at'],
    supplier: ['المورد', 'مورد', 'supplier', 'vendor'],
    phone: ['التليفون', 'الهاتف', 'الموبايل', 'تليفون', 'phone', 'mobile', 'tel', 'telephone'],
    details: ['الوصف', 'وصف', 'التفاصيل', 'تفاصيل', 'ملاحظات', 'details', 'description', 'notes', 'note', 'comment']
  };
  function buildHeaderMap(headerRow) {
    var norm = headerRow.map(normHeader);
    var ignoreNorm = IGNORE_HEADERS.map(normHeader);
    var aliasNorm = {};
    Object.keys(FIELD_ALIASES).forEach(function (f) {
      aliasNorm[f] = FIELD_ALIASES[f].map(normHeader);
    });
    var map = {}, used = {}, matched = {};
    /* exact first, then contains, so "سعر البيع" wins over "سعر البيع قطاعي" and
       a column called "كود الصنف (باركود)" still lands on barcode */
    var FIELDS = ['name', 'barcode', 'price', 'price2', 'cost', 'qty', 'unit', 'category', 'minQty', 'model', 'date', 'supplier', 'phone', 'details'];
    var blocked = {};
    norm.forEach(function (h, i) { if (ignoreNorm.indexOf(h) >= 0) blocked[i] = 1; });
    /* alias priority first: a column literally called «الباركود» beats «كود الصنف»,
       and the field order above settles the rest */
    FIELDS.forEach(function (field) {
      for (var a = 0; a < aliasNorm[field].length; a++) {
        var want = aliasNorm[field][a];
        for (var i = 0; i < norm.length; i++) {
          if (used[i] || blocked[i] || norm[i] !== want) continue;
          map[field] = i; used[i] = 1; matched[field] = headerRow[i]; return;
        }
      }
    });
    /* then a looser pass for columns with extra words around the same name */
    FIELDS.forEach(function (field) {
      if (map[field] !== undefined) return;
      for (var j = 0; j < norm.length; j++) {
        if (used[j] || blocked[j] || !norm[j] || norm[j].length < 4) continue;
        var hit = aliasNorm[field].some(function (a) { return a.length > 3 && norm[j].indexOf(a) >= 0; });
        if (hit) { map[field] = j; used[j] = 1; matched[field] = headerRow[j]; return; }
      }
    });
    var ignored = headerRow.filter(function (h, i) { return !used[i] && String(h || '').trim() !== ''; });
    return { map: map, matched: matched, ignored: ignored, header: headerRow };
  }

  /* 112: فهرس باركود واحد بدل بحث في كل صنف لكل صف — 8 آلاف صف × 8 آلاف صنف كانت هتجمّد الشاشة */
  function codeIndex(){
    var set = Object.create(null);
    var ps = S.products || [];
    for (var i = 0; i < ps.length; i++) {
      var b = String(ps[i].barcode || '').trim();
      if (!b) continue;
      var vs = codeVariants(b);
      for (var j = 0; j < vs.length; j++) set[vs[j]] = 1;
    }
    return set;
  }
  function rowsToItems(rows) {
    if (!rows || !rows.length) return { items: [], errors: [], mapping: null };
    var hm = buildHeaderMap(rows[0]);
    var map = hm.map;
    if (map.name === undefined) {
      return { items: [], errors: [{ row: 1, msg: 'مفيش عمود فيه اسم الصنف — لازم عمود اسم' }], mapping: { matched: hm.matched, ignored: hm.ignored, fields: [] } };
    }
    var items = [], errors = [], idx = codeIndex();
    for (var r = 1; r < rows.length; r++) {
      var row = rows[r];
      if (!row || row.join('').trim() === '') continue;
      var name = String(row[map.name] == null ? '' : row[map.name]).trim();
      if (!name) { errors.push({ row: r + 1, msg: 'السطر من غير اسم' }); continue; }
      var bc = map.barcode !== undefined ? toAsciiDigits(row[map.barcode]).trim() : '';
      if (bc) { var vv = codeVariants(bc), dup = false; for (var vi = 0; vi < vv.length; vi++) if (idx[vv[vi]]) { dup = true; break; }
        if (dup) { errors.push({ row: r + 1, msg: 'الباركود مستخدم قبل كده: ' + bc, name: name }); continue; } }
      var qty = map.qty !== undefined ? parseNumLoose(row[map.qty]) : 0;
      var price = map.price !== undefined ? parseNumLoose(row[map.price]) : 0;
      var cost = map.cost !== undefined ? parseNumLoose(row[map.cost]) : 0;
      /* a cost of exactly 1 in a real export is a placeholder, not a cost */
      var placeholderCost = false;
      if (cost === 1) { cost = 0; placeholderCost = true; }
      var item = {
        name: name, barcode: bc, cost: cost, price: price, placeholderCost: placeholderCost,
        price2: map.price2 !== undefined ? parseNumLoose(row[map.price2]) : 0,
        qty: qty,
        date: importDate(map.date !== undefined ? String(row[map.date] || '').trim() : ''),
        model: map.model !== undefined ? String(row[map.model] || '').trim() : '',
        unit: map.unit !== undefined ? String(row[map.unit] || '').trim() : '',
        category: map.category !== undefined ? String(row[map.category] || '').trim() : '',
        details: map.details !== undefined ? String(row[map.details] || '').trim() : '',
        minQty: map.minQty !== undefined && String(row[map.minQty] || '').trim() !== '' ? parseNumLoose(row[map.minQty]) : null
      };
      if (placeholderCost) errors.push({ row: r + 1, msg: 'التكلفة في الملف 1 — اتسجلت فاضية بدل ما تبقى رقم مش حقيقي', name: name, warn: true });
      else if (!price && !cost) errors.push({ row: r + 1, msg: 'السعر والتكلفة صفر — هيتضاف بس راجع السعر', name: name, warn: true });
      items.push(item);
    }
    var fields = Object.keys(map).map(function (f) { return { field: f, column: hm.matched[f] }; });
    return { items: items, errors: errors, mapping: { fields: fields, ignored: hm.ignored } };
  }

  /* keeps the date written in the file; Excel serial numbers and dd/mm/yyyy are both understood */
  function importDate(v) {
    if (!v) return todayISO();
    var s = String(v).trim();
    if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0, 10);
    var m = s.match(/^(\d{1,2})[\/\-\.](\d{1,2})[\/\-\.](\d{2,4})$/);
    if (m) {
      var d = Number(m[1]), mo = Number(m[2]), y = Number(m[3]);
      if (y < 100) y += 2000;
      if (d > 12 && mo <= 12) { } else if (mo > 12) { var t = d; d = mo; mo = t; }
      if (mo >= 1 && mo <= 12 && d >= 1 && d <= 31) return y + '-' + pad(mo) + '-' + pad(d);
    }
    if (/^\d+(\.\d+)?$/.test(s)) {
      var serial = Number(s);
      if (serial > 20000 && serial < 60000) {
        var dt = new Date(Date.UTC(1899, 11, 30) + serial * 86400000);
        return dt.getUTCFullYear() + '-' + pad(dt.getUTCMonth() + 1) + '-' + pad(dt.getUTCDate());
      }
    }
    return todayISO();
  }

  /* 112: لزق مباشر من Excel أو Sheets — تاب أو فاصلة، عناوين أو من غيرها */
  function splitLines(text) {
    var t = String(text || '').replace(/\r\n?/g, '\n');
    var lines = t.split('\n');
    while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
    return lines;
  }
  function parseDelimited(text) {
    var lines = splitLines(text);
    if (!lines.length) return [];
    var tab = lines[0].indexOf('\t') >= 0;
    if (tab) return lines.map(function (l) { return l.split('\t'); });
    var rows = [], row = [], cur = '', q = false;
    for (var i = 0; i < text.length; i++) {
      var ch = text.charAt(i);
      if (q) {
        if (ch === '"') { if (text.charAt(i + 1) === '"') { cur += '"'; i++; } else q = false; }
        else cur += ch;
      } else if (ch === '"') q = true;
      else if (ch === ',') { row.push(cur); cur = ''; }
      else if (ch === '\n') { row.push(cur); rows.push(row); row = []; cur = ''; }
      else if (ch === '\r') { }
      else cur += ch;
    }
    row.push(cur); rows.push(row);
    while (rows.length && rows[rows.length - 1].join('').trim() === '') rows.pop();
    return rows;
  }
  function looksBinary(text) {
    var head = String(text || '').slice(0, 120);
    if (head.indexOf('PK\u0003\u0004') === 0) return 'xlsx';
    for (var i = 0; i < head.length; i++) if (head.charCodeAt(i) === 0) return 'binary';
    return '';
  }
  /* من غير صف عناوين: بنفترض ترتيب التصدير الشائع، والمعاينة بتوري النتيجة قبل أي كتابة */
  function parseImportText(text) {
    var bin = looksBinary(text);
    if (bin) return { items: [], errors: [], mapping: null, code: bin };
    var rows = parseDelimited(text);
    if (!rows.length) return { items: [], errors: [], mapping: null, code: 'empty' };
    var hm = buildHeaderMap(rows[0]);
    if (hm.map.name === undefined) {
      var guess = ['barcode', 'name', 'price', 'cost', 'qty', 'unit', 'date', 'price2', 'category'];
      var synth = rows[0].map(function (_, i) { return guess[i] || ('c' + i); });
      var withHdr = [synth].concat(rows);
      var res = rowsToItems(withHdr);
      res.assumed = true;
      return res;
    }
    return rowsToItems(rows);
  }

  function parseImport(text, isBinary) {
    if (isBinary) return xlsxRows(text).then(rowsToItems);
    return Promise.resolve(rowsToItems(csvRows(text)));
  }

  function applyImport(items){
    if(!unlocked()||!can('import')||transactionBusy||!items||!items.length)return Promise.resolve(null);
    var products=[],opening=[],start=periodStart(),today=todayISO();
    items.forEach(function(it){
      var p={id:'p'+uid(12),name:it.name,barcode:it.barcode,model:it.model||'',unit:it.unit||'قطعة',cost:it.cost,price:it.price,price2:num(it.price2)||0,category:it.category||'',openQty:0,minQty:it.minQty,details:it.details||'',image:null,createdAt:Date.now()};
      products.push(p);
      var qty=num(it.qty);
      if(qty)opening.push(postRow({type:'opening_stock',ref:'OPEN-'+start,date:start,sourceDate:it.date||today,productId:p.id,name:p.name,qty:qty,amount:r2(qty*num(p.cost)),cost:num(p.cost),memo:'رصيد افتتاحي مستورد'}));
    });
    var next=S.products.concat(products), entries=productChunkEntries(next);appendBook(entries,'ledger',opening);
    return bookTxn(entries,function(){S.products=next;productMap=null;productDirty=false;opening.forEach(function(r){S.ledger.push(r);});return products.length;},'الاستيراد ما اتحفظش. المنتجات والحركات القديمة زي ما هي.');
  }

  /* ---------- shifts / drawer ---------- */
  function currentShift() {
    for (var i = S.shifts.length - 1; i >= 0; i--) if (!S.shifts[i].closedAt) return S.shifts[i];
    return null;
  }
  function openShift(cash, by) {
    if (currentShift()) return currentShift();
    var sh = {
      id: 'sh' + uid(8), no: 'SH' + String(S.shifts.length + 1).padStart(3, '0'),
      openedAt: Date.now(), date: todayISO(), openingCash: num(cash), by: by || '',
      closedAt: null, countedCash: null, expectedCash: null, diff: null
    };
    S.shifts.push(sh);
    save();
    return sh;
  }
  function shiftTotals(id) {
    var cash = 0, credit = 0, count = 0, returns = 0, by = {};
    S.ledger.forEach(function (e) {
      if (e.shiftId !== id) return;
      if (e.type === 'sale') { payBucketAdd(by, e); count++; }
      if (e.type === 'return') { payBucketAdd(by, e); returns += -num(e.amount); }
    });
    var pt = payTotals(by);
    cash = pt.cash; credit = pt.credit;
    var sh = null;
    for (var i = 0; i < S.shifts.length; i++) if (S.shifts[i].id === id) sh = S.shifts[i];
    var opening = sh ? num(sh.openingCash) : 0;
    return { cash: cash, credit: credit, electronic: pt.electronic, collected: pt.collected, by: pt.by, count: count, returns: returns, opening: opening, expected: Math.round((opening + cash) * 100) / 100 };
  }
  function closeShift(id, counted, by) {
    var sh = null;
    for (var i = 0; i < S.shifts.length; i++) if (S.shifts[i].id === id) sh = S.shifts[i];
    if (!sh || sh.closedAt) return null;
    var t = shiftTotals(id);
    /* الباب ده مقفول: مفيش قفل من غير عد، ومفيش قفل على صفر والدرج فيه فلوس */
    if (counted === null || counted === undefined || String(counted).trim() === '') return null;
    var countedN = num(counted);
    if (isNaN(countedN) || countedN < 0) return null;
    if (countedN <= 0 && t.expected > 0) return null;
    sh.closedAt = Date.now();
    sh.countedCash = countedN;
    sh.expectedCash = t.expected;
    sh.diff = Math.round((countedN - t.expected) * 100) / 100;
    sh.sales = t.cash; sh.credit = t.credit; sh.count = t.count; sh.by2 = by || '';
    save();
    return sh;
  }

  /* ---------- product analysis ---------- */
  function productAnalysis(from, to) {
    var map = {};
    S.ledger.forEach(function (e) {
      if (!between(e.date, from, to)) return;
      if (e.type !== 'sale' && e.type !== 'return' && e.type !== 'void') return;
      if (!e.productId) return;
      var m = map[e.productId] || (map[e.productId] = { id: e.productId, name: e.name, qty: 0, value: 0, profit: 0 });
      m.qty += -num(e.qty);
      m.value += -num(e.amount);
      m.profit += -num(e.amount) + num(e.cost);
    });
    var all = S.products.map(function (p) {
      var m = map[p.id] || { id: p.id, name: p.name, qty: 0, value: 0, profit: 0 };
      m.left = qtyOf(p); m.cost = num(p.cost);
      return m;
    });
    var sold = all.filter(function (m) { return m.qty > 0; }).sort(function (x, y) { return y.qty - x.qty; });
    var dead = all.filter(function (m) { return m.qty <= 0 && m.left > 0; }).sort(function (x, y) { return (y.left * y.cost) - (x.left * x.cost); });
    return { sold: sold, dead: dead };
  }

  /* ---------- year end / new year ---------- */
  /* 122: الأرشيف بيتكتب أجزاء في IndexedDB، مش مفتاح واحد في localStorage.
     السبب: أرشيف سنة كاملة بحجم ~2,660 حرف للفاتورة، فسنة بـ9,682 فاتورة
     = ~25 مليون حرف، وlocalStorage سقفه 4.7 مليون. الكتابة كانت بتفشل
     في نص الطريق والأرشيف كان بيضيع. */
  var ARCH_SEC=['sales','purchases','expenses','returns','quotes','vouchers','purchaseReturns','payroll','advances','ledger','customers'];
  var archDirty=false, archWriteErr='';
  function archChunk(year,sec,i){return 'pos.archive.'+year+'.'+sec+'.'+i;}
  /* بصمة خفيفة على الـid بتاعة كل صف: بتكشف القطع الناقص والصفوف الضايعة */
  function archSig(arr){var h=2166136261;for(var i=0;i<arr.length;i++){var id=String(arr[i]&&arr[i].id||'');for(var j=0;j<id.length;j++){h^=id.charCodeAt(j);h=(h*16777619)>>>0;}}return h;}
  function archHeaderFor(a){
    var h={year:(a&&a.year)!==undefined?a.year:0,start:(a&&a.start)||'',end:(a&&a.end)||'',closedAt:(a&&a.closedAt)||0,
      summary:(a&&a.summary)||null,stockValue:(a&&a.stockValue)||0,creditOwed:(a&&a.creditOwed)||0,
      counts:{},sig:{},n:{},recovered:(a&&a.recovered)?1:0};
    ARCH_SEC.forEach(function(sec){
      var arr=Array.isArray(a&&a[sec])?a[sec]:[];
      h.counts[sec]=arr.length;h.sig[sec]=archSig(arr);h.n[sec]=Math.ceil(arr.length/CHUNK);
    });
    return h;
  }
  function archiveEntriesFor(map){
    var entries=[],meta={v:2,years:{}};
    Object.keys(map||{}).forEach(function(y){
      var a=map[y]||{},h=archHeaderFor(a);
      ARCH_SEC.forEach(function(sec){
        var arr=Array.isArray(a[sec])?a[sec]:[],n=h.n[sec];
        for(var i=0;i<n;i++)entries.push([archChunk(y,sec,i),arr.slice(i*CHUNK,(i+1)*CHUNK)]);
      });
      meta.years[y]=h;
    });
    entries.push([K.archives,meta]);
    return entries;
  }
  function archiveEntries(){return archiveEntriesFor(S.archives);}
  /* كتابة الأرشيف كلها في معاملة واحدة: يا كله على القرص يا مفيش حاجة اتغيرت */
  function writeArchives(){
    archDirty=true;
    return persistAtomic(archiveEntries()).then(function(){archDirty=false;return true;},function(e){
      archWriteErr=errName(e);SAVE_FAILED++;throw e;
    });
  }
  function readArchiveYear(year,h){
    h=h||{};
    var out={};
    return Promise.all(ARCH_SEC.map(function(sec){
      var n=Number(h.n&&h.n[sec]); if(!Number.isSafeInteger(n)||n<0)n=Math.ceil(Number(h.counts&&h.counts[sec]||0)/CHUNK);
      var parts=[]; for(var i=0;i<n;i++)parts.push(persisted(archChunk(year,sec,i)));
      return Promise.all(parts).then(function(list){
        var arr=[]; for(var j=0;j<list.length;j++){ if(Array.isArray(list[j]))arr=arr.concat(list[j]); }
        out[sec]=arr;
      });
    })).then(function(){return out;});
  }
  /* بنقرا الأرشيف تاني من القرص قبل ما نقول إن السنة اتقفلت */
  function verifyArchive(year){
    var a=(S.archives&&S.archives[year]);
    if(!a)return Promise.reject({code:'verify',fields:['missing']});
    var h=archHeaderFor(a);
    return readArchiveYear(year,h).then(function(got){
      var bad=[];
      ARCH_SEC.forEach(function(sec){
        var want=h.counts[sec],rows=got[sec]||[];
        if(rows.length!==want)bad.push(sec+':عدد '+rows.length+'/'+want);
        else if(want&&archSig(rows)!==h.sig[sec])bad.push(sec+':بصمة');
      });
      if(bad.length)throw {code:'verify',fields:bad};
      return true;
    });
  }
  /* تحميل الأرشيف عند فتح التطبيق: الهيدر صغير في pos.archives، والصفوف أجزاء */
  function hydrateArchives(){
    var meta=S.archives;
    if(!meta||typeof meta!=='object'){return Promise.resolve();}
    if(meta.v!==2||!meta.years){
      /* شكل قديم: الأرشيف كامل جوه المفتاح نفسه — بنسيبه زي ما هو ونحوّله عند أول حفظ */
      return Promise.resolve();
    }
    var years=Object.keys(meta.years);
    var out={};
    return Promise.all(years.map(function(y){
      return readArchiveYear(y,meta.years[y]).then(function(g){out[y]=Object.assign({},meta.years[y],g);});
    })).then(function(){S.archives=out;archDirty=false;});
  }
  /* 5) أي أرشيف قديم اتكتب في IndexedDB ومابقاش متشاف لازم يفضل متاح */
  function recoverOrphanArchives(){
    var found={};
    try{Object.keys(overlay).forEach(function(k){
      var m=/^pos\.archive\.(\d{4})\.(sales|purchases|expenses|returns|quotes|ledger|customers)\.(\d+)$/.exec(k);
      if(m){var y=m[1],sec=m[2],i=Number(m[3]);found[y]=found[y]||{n:{}};found[y].n[sec]=Math.max(found[y].n[sec]||0,i+1);}
    });}catch(e){return Promise.resolve(0);}
    var years=Object.keys(found).filter(function(y){return !(S.archives&&S.archives[y]);});
    if(!years.length)return Promise.resolve(0);
    return Promise.all(years.map(function(y){
      return readArchiveYear(y,{n:found[y].n}).then(function(g){
        var dates=[];ARCH_SEC.forEach(function(sec){(g[sec]||[]).forEach(function(r){if(r&&r.date)dates.push(String(r.date).slice(0,10));});});
        dates.sort();
        S.archives[y]=Object.assign({year:Number(y),start:dates[0]||'',end:dates[dates.length-1]||'',closedAt:0,
          summary:null,stockValue:0,creditOwed:0,recovered:1},g);
      });
    })).then(function(){archDirty=true;return years.length;});
  }
  /* 124: استرجاع باللي في الأجزاء نفسها، مش بالـmeta.
     الـmeta بتاعة الدفتر اتكتبت فوقها الأرصدة الافتتاحية، فكانت بتمنع
     استرجاع 2,771 حركة كانت لسه على القرص. بنقرا الأجزاء كلها، بنضم
     اللي مش موجود، وبنشيل بس الصفوف اللي أرشيف سنة فيها بالفعل. */
  var RECOVER_FIELDS=['sales','ledger','returns','expenses','vouchers','purchases','quotes'];
  var OUT_OF_PERIOD={};
  function rowKey(r){
    if(!r||typeof r!=='object')return '';
    if(r.id)return 'id:'+String(r.id);
    /* صف قديم من غير معرّف: المفتاح لازم يشمل كل حاجة بتفرّق صفين —
       من غير كده اتنين مصروف بنفس المبلغ في نفس اليوم يتلخّصوا في واحد. */
    return 'k:'+[r.type,r.ref,r.date,r.productId,r.qty,r.amount,r.memo,r.no,r.name,r.cat,r.supplier,r.who,r.note].join('|');
  }
  function summaryForRows(rows){
    var keep={sales:S.sales,returns:S.returns,purchases:S.purchases,expenses:S.expenses};
    var dates=[];
    ['sales','returns','purchases','expenses','vouchers'].forEach(function(k){(rows[k]||[]).forEach(function(r){if(r&&r.date)dates.push(String(r.date).slice(0,10));});});
    dates.sort();
    var start=dates[0]||'',end=dates[dates.length-1]||'';
    var out={start:start,end:end,summary:null};
    try{
      S.sales=rows.sales||[];S.returns=rows.returns||[];S.purchases=rows.purchases||[];S.expenses=rows.expenses||[];
      out.summary=summaryBetween(start||'0000-01-01',end||'9999-12-31');
    }catch(e){out.summary=null;}
    S.sales=keep.sales;S.returns=keep.returns;S.purchases=keep.purchases;S.expenses=keep.expenses;
    return out;
  }
  function recoverFromChunks(){
    var report={}, entries=[];
    function reFor(k){return new RegExp('^'+String(k).replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'\\.(\\d+)$');}
    return Promise.all(RECOVER_FIELDS.map(function(field){
      var key=storageKey(field), keys=[], re=reFor(key), maxIdx=-1;
      Object.keys(overlay).forEach(function(k){var m=re.exec(k);if(m){var i=Number(m[1]);keys.push([i,k]);if(i>maxIdx)maxIdx=i;}});
      if(!keys.length)return null;
      keys.sort(function(a,b){return a[0]-b[0];});
      return Promise.all(keys.map(function(x){return persisted(x[1]);})).then(function(list){
        var all=[];
        list.forEach(function(p){if(Array.isArray(p))all=all.concat(p);});
        if(!all.length)return;
        /* الدمج لازم يكون ثابت مهما فتحنا: كل صف في الجزء بيتسجّل بعدّاده،
           وصف الكتاب الحي بيتخصم منه مرة واحدة بس لو هو نفسه موجود في الجزء.
           الصف من غير معرّف مش مكرر لمجرد إن شكله زي صف تاني — التكرار
           الحقيقي هو نفس المعرّف، أو نفس الصف اللي اتكتب في الجزء والكتاب مع بعض. */
        var live=S[field]||[], out=[], have={}, ids={}, dups=0, extra=0;
        all.forEach(function(r){
          if(!r||typeof r!=='object')return;
          if(r.id){var ik='id:'+String(r.id);if(ids[ik]){dups++;return;}ids[ik]=1;}
          var k2=rowKey(r);if(k2)have[k2]=(have[k2]||0)+1;
          out.push(r);
        });
        live.forEach(function(r){
          if(!r||typeof r!=='object')return;
          var k2=rowKey(r);
          if(k2&&have[k2]>0){have[k2]--;return;}       /* نفس الصف موجود في الجزء */
          if(!r.id){r.id=uid(12);extra++;}             /* صف زيادة بجد: ياخد معرّف يثبته */
          if(k2)have[k2]=(have[k2]||0)+1;
          out.push(r);
        });
        if(dups||extra){
          try{S.settings.loadDropped=(Number(S.settings.loadDropped)||0)+dups;}catch(e){}
          console.warn('[load] '+field+': kept '+out.length+', same-id duplicates in chunks '+dups+', extra live rows kept '+extra);
        }
        var archKeys={};
        Object.keys(S.archives||{}).forEach(function(y){
          var a=S.archives[y]||{};
          ARCH_SEC.forEach(function(sec){(a[sec]||[]).forEach(function(r){var k2=rowKey(r);if(k2)archKeys[k2]=1;});});
        });
        var dropped=0, final=[];
        out.forEach(function(r){var k2=rowKey(r);if(k2&&archKeys[k2]){dropped++;return;}final.push(r);});
        /* 126/127: أي صف تاريخه قبل بداية السنة الحالية بيتنقل لأرشيف سنته —
           سواء كان مستعاد أو كان في الكتاب الحي أصلاً. صف تاريخه مش مفهوم
           بيتسيب مكانه وبيتبلّغ عنه، مش بيتنقل بالتخمين. */
        var ps=S.settings&&S.settings.periodStart||'';
        if(ps&&ps>todayISO())ps='';   /* بداية موسم في المستقبل مش حدّ صالح للنقل */
        var moved=0, nodate=0;
        if(ps){
          var stay=[];
          final.forEach(function(r){
            var d=String(r&&r.date||'').slice(0,10);
            if(!isRealDate(d)){nodate++;stay.push(r);return;}
            if(d<ps){var y=d.slice(0,4);(OUT_OF_PERIOD[y]=OUT_OF_PERIOD[y]||{})[field]=(OUT_OF_PERIOD[y][field]||[]).concat([r]);moved++;}
            else stay.push(r);
          });
          final=stay;
        }
        var net=final.length-live.length;
        if(net<0&&!moved){final=live.slice();net=0;}   /* ممنوع أي مسار تحميل يقلّل كتاب */
        if(net<=0&&!dropped&&!moved&&!nodate)return;
        S[field]=final;
        report[field]={added:net>0?net:0,dropped:dropped,moved:moved,nodate:nodate,total:final.length};
        /* 125: إعادة الكتابة بالشكل القياسي في نفس لحظة الاسترجاع.
           من غير ده، أول فاتورة جديدة بتكتب ذيل الأجزاء بس والـmeta بتدّعي
           الطول الكامل، وأول إعادة فتح بتشوف تعارض وتقفل الكتب. */
        var n=Math.ceil(final.length/CHUNK);
        for(var i=0;i<n;i++)entries.push([chunkName(key,i),final.slice(i*CHUNK,(i+1)*CHUNK)]);
        entries.push([key+'.meta',{n:n,len:final.length}]);
        var prev=overlay[key+'.meta'], pn=(prev&&Number(prev.n))||0;
        var upTo=Math.max(pn,maxIdx+1);
        for(var j=n;j<upTo;j++)entries.push([chunkName(key,j),[]]);
      });
    })).then(function(){
      var years=Object.keys(OUT_OF_PERIOD);
      years.forEach(function(y){
        var rows=OUT_OF_PERIOD[y];
        var existing=S.archives&&S.archives[y];
        if(existing){
          /* السنة ليها أرشيف: الصفوف اللي تاريخها قبل الموسم بتنضم ليه،
             ومايتكررش صف موجود بالفعل */
          var have={};
          ARCH_SEC.forEach(function(sec){(existing[sec]||[]).forEach(function(r){var k2=rowKey(r);if(k2)have[k2]=1;});});
          ARCH_SEC.forEach(function(sec){
            (rows[sec]||[]).forEach(function(r){
              var k2=rowKey(r);if(k2&&have[k2])return;if(k2)have[k2]=1;
              existing[sec]=(existing[sec]||[]).concat([r]);
            });
          });
          /* 130: المدى بيتحسب من الصفوف اللي في الأرشيف فعلاً، مش من وقت الإقفال */
          var allRows={};ARCH_SEC.forEach(function(sec){allRows[sec]=existing[sec]||[];});
          var info3=summaryForRows(allRows);
          if(info3.start)existing.start=info3.start;
          if(info3.end)existing.end=info3.end;
          if(info3.summary)existing.summary=info3.summary;
          return;
        }
        var info=summaryForRows(rows);
        var a={year:Number(y),start:info.start,end:info.end,closedAt:0,summary:info.summary,
          stockValue:0,creditOwed:0,recovered:1};
        ARCH_SEC.forEach(function(sec){a[sec]=rows[sec]||[];});
        S.archives[y]=a;
      });
      if(years.length){archDirty=true;archiveEntries().forEach(function(e){entries.push(e);});}
      OUT_OF_PERIOD={};
      if(!entries.length){RECOVERED={};return 0;}
      return persistAtomic(entries).then(function(){
        /* بنقرا الأجزاء تاني بنفس طريقة loadBook قبل ما نكمل */
        return Promise.all(Object.keys(report).map(function(field){
          var key=storageKey(field);
          return persisted(key+'.meta').then(function(meta){
            if(!meta||!Number.isSafeInteger(meta.n))throw {code:'recover-verify',field:field};
            var parts=[];
            for(var i=0;i<meta.n;i++)parts.push(persisted(chunkName(key,i)));
            return Promise.all(parts).then(function(ls){
              var sum=0,first=null,last=null;
              ls.forEach(function(p){if(!Array.isArray(p))throw {code:'recover-verify',field:field};sum+=p.length;if(p.length){if(first===null)first=p[0];last=p[p.length-1];}});
              var mem=S[field]||[];
              if(sum!==meta.len||sum!==mem.length)throw {code:'recover-verify',field:field};
              if(mem.length&&(rowKey(first)!==rowKey(mem[0])||rowKey(last)!==rowKey(mem[mem.length-1])))throw {code:'recover-verify',field:field};
            });
          });
        })).then(function(){RECOVERED=report;return Object.keys(report).length;});
      }).catch(function(e){RECOVER_WARN='recover:'+String((e&&(e.code||e.field))||e);RECOVERED=report;return Object.keys(report).length;});
    });
  }
  /* 128: صفوف ملهاش تاريخ محاسبي مقروء. مش بتتنقل ومش بتتحسب في أي سنة،
     لكن بتظهر باسمها وقيمتها عشان تتصحح — مش فلوس مخفية. */
  var UNDATED_LABELS={expenses:'مصروف',sales:'فاتورة',returns:'مرتجع',vouchers:'إيصال',purchases:'مشتريات',ledger:'حركة دفتر'};
  function undatedRows(){
    var out=[], expIds={};
    (S.expenses||[]).forEach(function(r){if(r&&r.id)expIds[r.id]=1;});
    ['expenses','sales','returns','vouchers','purchases','ledger'].forEach(function(field){
      (S[field]||[]).forEach(function(r){
        if(!r)return;
        var d=String(r.date||'').slice(0,10);
        if(isRealDate(d))return;
        /* 129: حركة الدفتر اللي بتعمل قيد نفس المصروف مش فلوس تانية —
           بتتعرض كصف يتاريخ لكن قيمتها ما تتجمعش مرتين */
        var mirror=(field==='ledger'&&String(r.type)==='expense'&&((r.docId&&expIds[r.docId])||(r.ref&&expIds[r.ref])))||false;
        out.push({field:field,id:r.id||'',kind:UNDATED_LABELS[field]||field,mirror:mirror,
          mirrorOf:mirror?String(r.docId||r.ref||''):'',
          what:String(r.cat||r.name||r.customer||r.party||r.memo||r.type||''),
          amount:num(r.amount!==undefined?r.amount:(r.total!==undefined?r.total:0)),
          ts:num(r.ts)||0,date:r.date===undefined?'':String(r.date)});
      });
    });
    return out;
  }
  function periodStart() {
    if (S.settings.periodStart) return S.settings.periodStart;
    return new Date().getFullYear() + '-01-01';
  }
  /* 122: آخر يوم اتداول فيه فعلاً — منه بالظبط بيبدأ الموسم الجديد */
  function lastTradingDay() {
    var max = '';
    function scan(a) { (a || []).forEach(function (r) { var d = String(r && r.date || '').slice(0, 10); if (d > max) max = d; }); }
    scan(S.sales); scan(S.returns); scan(S.vouchers); scan(S.expenses); scan(S.purchases); scan(S.ledger);
    return max;
  }
  function closeDateFor(year) {
    var cd = String(S.settings.closeDate || '12-31').split('-');
    var mo = pad(Number(cd[0]) || 12), dy = pad(Number(cd[1]) || 31);
    return year + '-' + mo + '-' + dy;
  }
  function dayAfter(iso) {
    var d = new Date(iso + 'T00:00:00');
    d.setDate(d.getDate() + 1);
    return todayISO(d);
  }
  function yearSummary() {
    var start = periodStart();
    var year = Number(start.slice(0, 4));
    var end = closeDateFor(year);
    if (end < start) end = closeDateFor(year + 1);
    var s = summaryBetween(start, end);
    var credit = S.customers.reduce(function (acc, c) { return acc + Math.max(0, customerOwed(c.id)); }, 0);
    return { year: year, start: start, end: end, summary: s, stockValue: stockValue(), creditOwed: credit, suppliers: s.purchases };
  }
  /* 122: الترتيب بقى: اكتب الأرشيف ← اقراه واتأكد ← وبعد كده بس امسح.
     الدالة بترجّع كائن الأرشيف نفسه (اللي بيقراه أي كود قديم) وفي نفس الوقت
     هو awaitable: أي حد بيعمل await بيستنى لحد ما الأرشيف يبقى على القرص
     والكتب تتمسح. لو أي خطوة فشلت، الـpromise بيترفض والكتب زي ما هي. */
  /* الإقفال السنوي: بيأرشف دفتر السنة ويتأكد إنه على القرص، وبعد كده بيفتح السنة
     الجديدة بقيود افتتاحية حقيقية بالمبالغ — قيمة المخزون لكل صنف، النقدية، رصيد
     كل عميل وكل مورد، رأس المال والأرباح المرحلة. كل رقم هنا مشتق من نفس الدفتر
     (journalByAccount) عشان الميزانية والميزان يفضلوا متطابقين بعد الإقفال. */
  function closeYear() {
    if (!READY || STORE_PROBLEM) return Promise.reject({ code: 'notready' });
    if (transactionBusy) return Promise.reject({ code: 'busy' });
    if (!can('yearClose')) return Promise.reject({ code: 'denied' });
    var info = yearSummary();
    /* سنة ليها أرشيف ما تتقفلش تاني: الإقفال التاني كان بيدهس أرشيف حقيقي */
    if (S.archives && Object.prototype.hasOwnProperty.call(S.archives, info.year)) return Promise.reject({ code: 'archived', year: info.year });
    var hasDocs = ['sales', 'purchases', 'expenses', 'returns', 'vouchers', 'purchaseReturns', 'payroll', 'advances'].some(function (k) { return (S[k] || []).length > 0; });
    var hasMoves = (S.ledger || []).some(function (e) { return e && e.type !== 'opening'; });
    /* قيود الافتتاحية لوحدها مش حركة: من غير الشرط ده كان ينفع تقفل تاني بعد الإقفال
       على طول، فالسنة الجديدة تترحّل مرتين */
    if (!hasDocs && !hasMoves) return Promise.reject({ code: 'empty' });
    var today = todayISO();
    var lt = lastTradingDay();
    var end = info.end > today ? today : info.end;
    /* 4) الإقفال قبل التاريخ المحدد: السنة المقفولة بتخلص عند آخر يوم بيع فعلي،
       والموسم الجديد بيبدأ من اليوم اللي بعده — مش من تاريخ الإقفال في الإعدادات */
    if (info.end > today && lt && lt < end) end = lt;
    if (end < info.start) return Promise.reject({ code: 'range' });

    /* اللي اتاريخه بعد يوم الإقفال بيفضل في السنة الجديدة، مش بيتأرشف ومش بيتمسح */
    function upto(arr) {
      var old = [], rest = [];
      (arr || []).forEach(function (r) {
        var d = String((r && r.date) || '').slice(0, 10);
        if (!d || d <= end) old.push(r); else rest.push(r);
      });
      return { old: old, rest: rest };
    }
    var BOOKS = ['sales', 'purchases', 'expenses', 'returns', 'quotes', 'vouchers', 'purchaseReturns', 'payroll', 'advances', 'ledger'];
    var cut = {};
    BOOKS.forEach(function (k) { cut[k] = upto(S[k]); });

    var qtys = {};
    S.products.forEach(function (p) { qtys[p.id] = qtyOf(p); });

    var archive = {
      year: info.year, start: info.start, end: end, closedAt: Date.now(),
      summary: summaryBetween(info.start, end), stockValue: info.stockValue, creditOwed: info.creditOwed,
      sales: cut.sales.old, purchases: cut.purchases.old, expenses: cut.expenses.old,
      returns: cut.returns.old, quotes: cut.quotes.old, vouchers: cut.vouchers.old,
      purchaseReturns: cut.purchaseReturns.old, payroll: cut.payroll.old, advances: cut.advances.old,
      ledger: cut.ledger.old, customers: S.customers.slice()
    };
    var plain = Object.assign({}, archive);          /* اللي بيتخزن في الذاكرة، بدون then */
    var had = Object.prototype.hasOwnProperty.call(S.archives, info.year);
    var prev = S.archives[info.year];
    var openDate = dayAfter(end);
    if (openDate > today) openDate = today;           /* 4) الإقفال ما يقفلش البيع */

    /* ---------- قيود الافتتاحية ---------- */
    var periodRows = journalByAccount('', end);
    var bal = {};
    periodRows.forEach(function (r) { bal[r.code] = r2(num(r.debit) - num(r.credit)); });   /* مدين موجب */
    var profit = 0;
    periodRows.forEach(function (r) { if (r.type === 'revenue' || r.type === 'expense') profit += -r.balance; });
    profit = r2(profit);

    var opening = [];
    /* signed > 0 مدين، signed < 0 دائن — نفس ترتيب الدفتر */
    function entry(code, signed, extra) {
      var a = r2(signed);
      if (!a) return;
      var o = { type: 'opening', ref: 'OPEN-' + info.year, date: openDate, code: code, debit: a > 0 ? a : 0, credit: a < 0 ? -a : 0, amount: a, memo: 'رصيد افتتاحي ' + (info.year + 1) };
      if (extra) Object.keys(extra).forEach(function (k) { o[k] = extra[k]; });
      opening.push(o);
    }

    /* المخزون: كل صنف بكميته وقيمته، والسطر بيشيل productId عشان الكمية تفضل متصلة */
    var stockRowsValue = 0;
    S.products.forEach(function (p) {
      var q = r2(qtys[p.id] || 0);
      if (!q) return;
      var c = r2(num(p.cost)), v = r2(q * c);
      stockRowsValue += v;
      opening.push({ type: 'opening', ref: 'OPEN-' + info.year, date: openDate, code: '1200',
        debit: v > 0 ? v : 0, credit: v < 0 ? -v : 0, amount: v, productId: p.id, name: p.name, qty: q, cost: c,
        memo: 'مخزون افتتاحي ' + (info.year + 1) });
    });
    entry('1200', r2(num(bal['1200']) - stockRowsValue), { memo: 'فروق تقييم المخزون الافتتاحي' });

    /* النقدية والبنك والمحافظ */
    ['1000', '1010', '1020'].forEach(function (code) { entry(code, num(bal[code]) || 0, { memo: 'نقدية افتتاحية' }); });

    /* كل عميل برصيده، والفروق على حساب العملاء نفسه */
    var custSum = 0;
    S.customers.forEach(function (c) {
      var owed = r2(num(customerOwed(c.id)));
      if (!owed) return;
      custSum += owed;
      entry('1100', owed, { customerId: c.id, name: c.name, memo: 'رصيد افتتاحي ' + (c.name || '') });
    });
    entry('1100', r2((num(bal['1100']) || 0) - custSum), { memo: 'فروق أرصدة العملاء الافتتاحية' });

    /* سلف الموظفين */
    var advSum = 0;
    (S.employees || []).forEach(function (emp) {
      var owed = r2(advanceBalance(emp.id));
      if (!owed) return;
      advSum += owed;
      entry('1150', owed, { employeeId: emp.id, name: emp.name, memo: 'سلفة افتتاحية ' + (emp.name || '') });
    });
    entry('1150', r2((num(bal['1150']) || 0) - advSum), { memo: 'فروق سلف افتتاحية' });

    /* كل مورد برصيده */
    var supNames = {};
    S.purchases.forEach(function (p) { if (p.supplier) supNames[String(p.supplier).trim()] = 1; });
    S.purchaseReturns.forEach(function (p) { if (p.supplier) supNames[String(p.supplier).trim()] = 1; });
    S.vouchers.forEach(function (v) { if (v.kind === 'out' && !v.toCustomer && v.party) supNames[String(v.party).trim()] = 1; });
    var supSum = 0;
    Object.keys(supNames).forEach(function (n) {
      var owed = r2(supplierOwed(n));
      if (!owed) return;
      supSum += owed;
      entry('2000', -owed, { supplierId: n, name: n, amount: owed, memo: 'رصيد افتتاحي ' + n });
    });
    entry('2000', r2((num(bal['2000']) || 0) + supSum), { memo: 'فروق أرصدة الموردين الافتتاحية' });

    /* ضريبة مستحقة ورواتب مستحقة ورأس مال وأرباح مرحلة */
    ['2100', '2200'].forEach(function (code) { entry(code, num(bal[code]) || 0, { memo: 'رصيد افتتاحي' }); });
    entry('3000', num(bal['3000']) || 0, { memo: 'رأس المال الافتتاحي' });
    entry('3100', r2((num(bal['3100']) || 0) - profit), { memo: 'أرباح مرحلة افتتاحية' });

    var dr = 0, cr = 0;
    opening.forEach(function (o) { dr += num(o.debit); cr += num(o.credit); });
    dr = r2(dr); cr = r2(cr);
    var odiff = r2(dr - cr);
    if (Math.abs(odiff) >= 0.01) {
      /* سطر توازن صريح بدل ما الميزانية تطلع مش متوازنة */
      entry('3100', -odiff, { memo: 'فروق ترحيل الافتتاحي' });
      dr = r2(dr + (odiff < 0 ? -odiff : 0));
      cr = r2(cr + (odiff > 0 ? odiff : 0));
    }
    archive.opening = { rows: opening.length, debit: dr, credit: cr, diff: r2(dr - cr), date: openDate };

    var before = {};
    BOOKS.forEach(function (k) { before[k] = S[k]; });
    var openBefore = {};
    S.products.forEach(function (p) { openBefore[p.id] = p.openQty; });

    transactionBusy = true;
    S.archives[info.year] = plain;
    /* نسخة أمان قبل المسح: لو فيه كلمة سر نسخ بتتعمل نسخة كاملة، ولو مفيش
       بنمشي على قوة الأرشيف اللي اتكتب واتقرا واتأكد منه فوق */
    var snapP = snapshotNow('pre-close').then(function () { return 'taken'; }, function () { return 'none'; });
    var done = snapP.then(function (snap) {
      return writeArchives().then(function () {
        return verifyArchive(info.year);
      }).then(function () {
        /* الأرشيف على القرص ومقروء — دلوقتي بس نمسح ونفتح السنة الجديدة */
        BOOKS.forEach(function (k) { S[k] = cut[k].rest; });
        S.ledger = cut.ledger.rest.slice();
        S.products.forEach(function (p) { p.openQty = 0; }); touchProducts();
        opening.forEach(function (o) { addLedger(o); });
        S.settings.periodStart = openDate;
        transactionBusy = false;
        bump();
        if (!save()) throw { code: 'save' };
        archive.snapshot = snap;
        return plain;
      });
    }).catch(function (e) {
      transactionBusy = false;
      /* رجّع الذاكرة زي ما كانت: مفيش سنة اتقفلت ومفيش فاتورة اتشالت */
      if (had) S.archives[info.year] = prev; else delete S.archives[info.year];
      BOOKS.forEach(function (k) { S[k] = before[k]; });
      S.products.forEach(function (p) { p.openQty = openBefore[p.id]; }); touchProducts();
      archDirty = true;
      throw e;
    });
    done.catch(function () { });
    try {
      Object.defineProperty(archive, 'then', { value: function (f, r) { return done.then(f, r); }, enumerable: false, configurable: true });
      Object.defineProperty(archive, 'catch', { value: function (f) { return done.catch(f); }, enumerable: false, configurable: true });
    } catch (e) { }
    return archive;
  }

  /* أرصدة افتتاحية يدوية: بتترحّل مرة واحدة على بداية السنة كقيود حقيقية،
     وكل عميل ومورد بصفه عشان شاشته تفضل مطابقة للميزانية. */
  function saveOpeningBalances(vals) {
    if (!unlocked() || !can('settings') || transactionBusy) return Promise.resolve({ ok: false, code: 'denied' });
    var start = periodStart(), ref = 'OPENBAL-' + start;
    var exists = (S.ledger || []).some(function (e) { return e.type === 'opening' && e.ref === ref; });
    if (exists) return Promise.resolve({ ok: false, code: 'exists' });
    var rows = [], dr = 0, cr = 0;
    function push(code, signed, extra) {
      var a = r2(num(signed));
      if (!a) return;
      var o = { type: 'opening', ref: ref, date: start, code: code, debit: a > 0 ? a : 0, credit: a < 0 ? -a : 0, amount: a, memo: 'رصيد افتتاحي ' + start };
      if (extra) Object.keys(extra).forEach(function (k) { o[k] = extra[k]; });
      rows.push(o);
    }
    push('1000', num(vals.cash));
    push('1010', num(vals.bank));
    push('1020', num(vals.wallet));
    (vals.customers || []).forEach(function (c) { push('1100', num(c.amount), { customerId: c.id, name: c.name, memo: 'رصيد افتتاحي ' + (c.name || '') }); });
    (vals.suppliers || []).forEach(function (s) { push('2000', -num(s.amount), { supplierId: s.name, name: s.name, amount: num(s.amount), memo: 'رصيد افتتاحي ' + (s.name || '') }); });
    rows.forEach(function (r) { dr += num(r.debit); cr += num(r.credit); });
    var capital = r2(dr - cr);
    if (!rows.length) return Promise.resolve({ ok: false, code: 'empty' });
    if (capital) push('3000', -capital, { memo: 'رأس مال افتتاحي' });
    transactionBusy = true;
    var added = rows.map(function (r) { return addLedger(r); });
    transactionBusy = false;
    if (!save()) return Promise.resolve({ ok: false, code: 'save' });
    try { logChange('أرصدة افتتاحية', start, '', 'قيد افتتاحي ' + added.length + ' سطر · رأس المال ' + capital); } catch (e) { }
    return Promise.resolve({ ok: true, rows: added.length, capital: capital, date: start });
  }

  /* ---------- سجل التغييرات ----------
     كل تعديل على سعر أو تكلفة أو إعداد بيتسجل: مين، إمتى، وقبل وبعد.
     بيتحفظ على الجهاز نفسه (مش جوه الدفاتر) وبيتقفل عند 400 سطر. */
  var CLOG_KEY = 'pos.changelog', CLOG_MAX = 400;
  function clogRead() {
    try { var r = JSON.parse(localStorage.getItem(CLOG_KEY) || '[]'); return Array.isArray(r) ? r : []; } catch (e) { return []; }
  }
  function logChange(kind, target, before, after) {
    try {
      var rows = clogRead();
      rows.unshift({ at: new Date().toISOString(), by: currentUserName() || '', kind: String(kind || ''), target: String(target || ''), before: before == null ? '' : String(before), after: after == null ? '' : String(after) });
      if (rows.length > CLOG_MAX) rows = rows.slice(0, CLOG_MAX);
      localStorage.setItem(CLOG_KEY, JSON.stringify(rows));
    } catch (e) { }
    return true;
  }
  function changeLog() { return clogRead(); }
  function clearChangeLog() { try { localStorage.removeItem(CLOG_KEY); } catch (e) { } return true; }

  /* ---------- أعمار الديون ----------
     بنوزّع اللي اتدفع على أقدم فاتورة الأول (زي ما المحاسب بيعمل)، والباقي بيتقسم
     على 4 خانات حسب عمر الفاتورة: لحد 30 يوم، 31-60، 61-90، وأكتر من 90.
     الافتتاحي بيتحسب أقدم فاتورة، والمرتجعات والمقبوضات بتتخصم منه. */
  function agingReport() {
    var today = todayISO();
    function ageDays(d) {
      var t = String(d || '').slice(0, 10);
      if (!t) return 0;
      var n = Math.round((new Date(today + 'T00:00:00') - new Date(t + 'T00:00:00')) / 86400000);
      return n > 0 ? n : 0;
    }
    function bucketOf(n) { return n <= 30 ? 0 : n <= 60 ? 1 : n <= 90 ? 2 : 3; }
    function emptyRow(name, id) { return { id: id || '', name: name, b: [0, 0, 0, 0], total: 0, oldest: 0, count: 0 }; }
    function apply(list, credit) {
      /* الأقدم الأول */
      list.sort(function (a, b) { return a.date < b.date ? -1 : a.date > b.date ? 1 : 0; });
      var left = r2(credit);
      for (var i = 0; i < list.length && left > 0; i++) {
        var take = Math.min(left, list[i].amount);
        list[i].amount = r2(list[i].amount - take);
        left = r2(left - take);
      }
      /* أي فايض بعد كل الفواتير (دفعة مقدمة) بيتخصم من الأحدث */
      if (left > 0) {
        for (var j = list.length - 1; j >= 0 && left > 0; j--) {
          var take2 = Math.min(left, list[j].amount);
          list[j].amount = r2(list[j].amount - take2);
          left = r2(left - take2);
        }
      }
    }

    /* العملاء */
    var cust = {};
    function crow(id, name) { if (!cust[id]) cust[id] = emptyRow(name, id); return cust[id]; }
    (S.sales || []).forEach(function (s) {
      if (s.voided) return;
      var cr = r2(num(saleCredit(s)));
      if (cr <= 0) return;
      var id = s.customerId || ('c:' + String(s.customer || '').trim());
      var row = crow(id, String(s.customer || 'عميل نقدي').trim() || 'عميل نقدي');
      row.inv = row.inv || [];
      row.inv.push({ date: String(s.date || '').slice(0, 10), amount: cr });
    });
    /* المرتجعات والمقبوضات والافتتاحي بيتخصموا من الفواتير */
    var custCredit = {};
    (S.returns || []).forEach(function (r) {
      if (r.voided) return;
      var sale = null;
      (S.sales || []).forEach(function (s) { if (s.id === r.saleId) sale = s; });
      if (!sale) return;
      var id = sale.customerId || ('c:' + String(sale.customer || '').trim());
      var cr = r2(r.credit != null ? num(r.credit) : 0);
      if (cr) custCredit[id] = r2((custCredit[id] || 0) + cr);
    });
    (S.vouchers || []).forEach(function (v) {
      if (v.voided || v.kind !== 'in' || !v.customerId) return;
      custCredit[v.customerId] = r2((custCredit[v.customerId] || 0) + num(v.amount));
    });
    (S.ledger || []).forEach(function (e) {
      if (e.type !== 'opening' || !e.customerId) return;
      var row = crow(e.customerId, String(e.name || '').trim());
      row.inv = row.inv || [];
      row.inv.push({ date: String(e.date || today).slice(0, 10), amount: r2(num(e.amount)) });
    });
    Object.keys(cust).forEach(function (id) {
      var row = cust[id];
      apply(row.inv || [], custCredit[id] || 0);
      (row.inv || []).forEach(function (x) {
        if (x.amount <= 0) return;
        var n = ageDays(x.date);
        row.b[bucketOf(n)] = r2(row.b[bucketOf(n)] + x.amount);
        row.total = r2(row.total + x.amount);
        if (n > row.oldest) row.oldest = n;
        row.count++;
      });
    });

    /* الموردين */
    var sup = {};
    function srow(name) { var k = String(name || '').trim(); if (!sup[k]) sup[k] = emptyRow(k, k); return sup[k]; }
    (S.purchases || []).forEach(function (p) {
      if (p.voided) return;
      var due = r2(num(p.total) - num(p.paid || 0));
      if (due <= 0) return;
      var row = srow(p.supplier);
      row.inv = row.inv || [];
      row.inv.push({ date: String(p.date || '').slice(0, 10), amount: due });
    });
    var supCredit = {};
    (S.purchaseReturns || []).forEach(function (r) {
      var k = String(r.supplier || '').trim();
      if (!k) return;
      supCredit[k] = r2((supCredit[k] || 0) + num(r.total));
    });
    (S.vouchers || []).forEach(function (v) {
      if (v.voided || v.kind !== 'out' || v.toCustomer) return;
      var k = String(v.party || '').trim();
      if (!k) return;
      supCredit[k] = r2((supCredit[k] || 0) + num(v.amount));
    });
    (S.ledger || []).forEach(function (e) {
      if (e.type !== 'opening' || !e.supplierId) return;
      var row = srow(e.supplierId);
      row.inv = row.inv || [];
      row.inv.push({ date: String(e.date || today).slice(0, 10), amount: r2(Math.abs(num(e.amount))) });
    });
    Object.keys(sup).forEach(function (k) {
      var row = sup[k];
      apply(row.inv || [], supCredit[k] || 0);
      (row.inv || []).forEach(function (x) {
        if (x.amount <= 0) return;
        var n = ageDays(x.date);
        row.b[bucketOf(n)] = r2(row.b[bucketOf(n)] + x.amount);
        row.total = r2(row.total + x.amount);
        if (n > row.oldest) row.oldest = n;
        row.count++;
      });
    });

    function pack(obj) {
      var out = [];
      Object.keys(obj).forEach(function (k) {
        var r = obj[k];
        if (r.total <= 0) return;
        out.push({ name: r.name, id: r.id, b: r.b, total: r.total, oldest: r.oldest, count: r.count });
      });
      out.sort(function (a, b) { return b.total - a.total; });
      var tot = [0, 0, 0, 0], all = 0;
      out.forEach(function (r) { for (var i = 0; i < 4; i++) tot[i] = r2(tot[i] + r.b[i]); all = r2(all + r.total); });
      return { rows: out, buckets: tot, total: all };
    }
    return { customers: pack(cust), suppliers: pack(sup), today: today };
  }

  /* ---------- تحديث البرنامج من غير APK ----------
     بيقرا ملف صغير من مستودع على GitHub، ولو فيه نسخة أحدث بينزّل ملف الكود الجديد،
     بيتأكد من البصمة بتاعته، وبيحفظه. النسخة الجديدة بتشتغل من أول فتحة بعده،
     ولو فيها مشكلة المحمّل بيرجع للنسخة اللي جوه التطبيق. */
  var UPD_DB = 'pos-update', UPD_STORE = 'files', UPD_KEY = 'bundle', UPD_TIMEOUT = 9000;
  var UPD_LAST = null;
  function updDb() {
    return new Promise(function (res, rej) {
      var q = indexedDB.open(UPD_DB, 1);
      q.onupgradeneeded = function () { try { q.result.createObjectStore(UPD_STORE); } catch (e) { } };
      q.onsuccess = function () { res(q.result); };
      q.onerror = function () { rej(q.error || new Error('db')); };
    });
  }
  function updStore(mode, fn) {
    return updDb().then(function (db) {
      return new Promise(function (res, rej) {
        var st = db.transaction(UPD_STORE, mode).objectStore(UPD_STORE);
        var rq = fn(st);
        rq.onsuccess = function () { res(rq.result); };
        rq.onerror = function () { rej(rq.error || new Error('store')); };
      });
    });
  }
  function updGet() { return updStore('readonly', function (st) { return st.get(UPD_KEY); }).then(function (r) { return r || null; }).catch(function () { return null; }); }
  function updPut(rec) { return updStore('readwrite', function (st) { return st.put(rec, UPD_KEY); }).then(function () { return true; }).catch(function () { return false; }); }
  function updDel() { return updStore('readwrite', function (st) { return st.delete(UPD_KEY); }).then(function () { return true; }).catch(function () { return false; }); }
  /* عنوان المستودع اللي البرنامج بيقرا منه — بيتبدّل وقت البناء */
  if (!window.UPDATE_FEED) window.UPDATE_FEED = { owner: 'ahlamnaema03-bit', repo: 'softdreams-updates', branch: 'main' };
  function updFeed() {
    if (window.__updateFeedUrl) return String(window.__updateFeedUrl);
    var f = window.UPDATE_FEED || {};
    if (!f.owner || !f.repo) return '';
    return 'https://raw.githubusercontent.com/' + f.owner + '/' + f.repo + '/' + (f.branch || 'main') + '/';
  }
  /* ملف النسخة بيتغير مع كل إصدار، ورابط raw بيحتفظ بالنسخة القديمة دقايق،
     فبنقراه من واجهة GitHub الأول (بتدي أحدث نسخة فورًا) وبنرجع لرابط raw لو فشلت. */
  function updManifestApi() {
    var f = window.UPDATE_FEED || {};
    if (!f.owner || !f.repo) return '';
    return 'https://api.github.com/repos/' + f.owner + '/' + f.repo + '/contents/update.json';
  }
  function updB64(b64) {
    var bin = atob(String(b64 || '').replace(/\s+/g, '')), bytes = new Uint8Array(bin.length), i;
    for (i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    try { return new TextDecoder('utf-8').decode(bytes); } catch (e) { return bin; }
  }
  function updFetch(url, asBytes, onProgress) {
    var ctl = null, timer = null;
    try { if (window.AbortController) ctl = new AbortController(); } catch (e) { }
    var opts = { cache: 'no-store' };
    if (ctl) { opts.signal = ctl.signal; timer = setTimeout(function () { try { ctl.abort(); } catch (e) { } }, UPD_TIMEOUT * 2); }
    return fetch(url, opts).then(function (r) {
      if (!r.ok) throw new Error('http ' + r.status);
      if (!asBytes) return r.text();
      var total = Number(r.headers.get('content-length') || 0), chunks = [], got = 0;
      if (!r.body || !r.body.getReader) return r.arrayBuffer();
      var reader = r.body.getReader();
      function pump() {
        return reader.read().then(function (x) {
          if (x.done) {
            var out = new Uint8Array(got), at = 0;
            chunks.forEach(function (c) { out.set(c, at); at += c.length; });
            return out.buffer;
          }
          chunks.push(x.value); got += x.value.length;
          if (onProgress) { try { onProgress(got, total); } catch (e) { } }
          return pump();
        });
      }
      return pump();
    }).then(function (v) { if (timer) clearTimeout(timer); return v; }, function (e) { if (timer) clearTimeout(timer); throw e; });
  }
  function updHex(buf) {
    var b = new Uint8Array(buf), s = '', i;
    for (i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s;
  }
  function updSha(buf) {
    if (!(window.crypto && window.crypto.subtle && window.crypto.subtle.digest)) return Promise.resolve('');
    return window.crypto.subtle.digest('SHA-256', buf).then(updHex, function () { return ''; });
  }
  /* بيرجّع {state:'new'|'none'|'shell'|'offline'|'error', info:{...}} */
  function updCheck() {
    var base = updFeed();
    if (!base) return Promise.resolve({ state: 'error', code: 'nofeed' });
    var api = window.__updateFeedUrl ? '' : updManifestApi();
    function fromRaw() { return updFetch(base + 'update.json?t=' + Date.now(), false); }
    function text() {
      if (!api) return fromRaw();
      return updFetch(api + '?t=' + Date.now(), false).then(function (t) {
        var j = null;
        try { j = JSON.parse(t); } catch (e) { return fromRaw(); }
        if (!j || !j.content) return fromRaw();
        return updB64(j.content);
      }).catch(function () { return fromRaw(); });
    }
    return text().then(function (txt) {
      var m = null;
      try { m = JSON.parse(txt); } catch (e) { return { state: 'error', code: 'badjson' }; }
      if (!m || !Number(m.versionCode) || !m.bundle) return { state: 'error', code: 'badmanifest' };
      var info = {
        ver: Number(m.versionCode), name: String(m.versionName || ''), notes: String(m.notes || ''),
        file: String(m.bundle), sha: String(m.sha256 || '').toLowerCase(), bytes: Number(m.bytes || 0),
        minShell: Number(m.minShell || 0), url: base + String(m.bundle), at: Date.now()
      };
      UPD_LAST = info;
      if (info.minShell && info.minShell > Number(BUILD_VER.code)) return { state: 'shell', info: info };
      if (info.ver <= Number(BUILD_VER.code)) return { state: 'none', info: info };
      return { state: 'new', info: info };
    }).catch(function (e) {
      var off = (typeof navigator !== 'undefined' && navigator.onLine === false);
      return { state: off ? 'offline' : 'error', code: String(e && e.message || e) };
    });
  }
  /* بينزّل الباقة ويتأكد منها ويحفظها. onProgress(got,total) */
  function updDownload(info, onProgress) {
    var meta = info || UPD_LAST;
    if (!meta || !meta.url) return Promise.resolve({ ok: false, code: 'noinfo' });
    return updFetch(meta.url + '?t=' + Date.now(), true, onProgress).then(function (buf) {
      return updSha(buf).then(function (sha) {
        if (!sha) return { ok: false, code: 'nocrypto' };
        if (meta.sha && sha !== meta.sha) return { ok: false, code: 'sha', got: sha };
        var text = '';
        try { text = new TextDecoder('utf-8').decode(new Uint8Array(buf)); } catch (e) { text = ''; }
        if (!text || text.length < 1000) return { ok: false, code: 'empty' };
        var rec = { ver: meta.ver, name: meta.name, code: text, sha: sha, bytes: buf.byteLength || text.length, at: Date.now(), shell: Number(BUILD_VER.code) };
        return updPut(rec).then(function (ok) {
          if (!ok) return { ok: false, code: 'store' };
          try { localStorage.removeItem('pos.badBundle'); } catch (e) { }
          return { ok: true, ver: meta.ver, name: meta.name, bytes: rec.bytes };
        });
      });
    }).catch(function (e) { return { ok: false, code: 'net', detail: String(e && e.message || e) }; });
  }
  /* التحديث اللي محفوظ ومستني فتحة جديدة */
  function updPending() {
    return updGet().then(function (rec) {
      if (!rec || !rec.ver || !rec.code) return null;
      if (Number(rec.ver) <= Number(BUILD_VER.code)) return null;
      return { ver: Number(rec.ver), name: String(rec.name || ''), bytes: Number(rec.bytes || 0), at: Number(rec.at || 0) };
    });
  }
  function updClear() { return updDel(); }
  function updApply() {
    try { if (window.POS && window.POS.lockApp) window.POS.lockApp(); } catch (e) { }
    setTimeout(function () { try { location.reload(); } catch (e) { } }, 150);
    return true;
  }
  function updState() { return UPD_LAST; }

  /* ---------- backups (device, automatic daily) ---------- */
  var bkpDb = null;
  function bkpOpen() {
    if (bkpDb) return bkpDb;
    bkpDb = new Promise(function (res, rej) {
      if (!window.indexedDB) { rej(new Error('no idb')); return; }
      var rq = indexedDB.open('pos-backups', 1);
      rq.onupgradeneeded = function () { if (!rq.result.objectStoreNames.contains('b')) rq.result.createObjectStore('b', { keyPath: 'id' }); };
      rq.onsuccess = function () { res(rq.result); };
      rq.onerror = function () { rej(rq.error); };
    });
    return bkpDb;
  }
  function bkpRun(mode, fn) {
    return bkpOpen().then(function (db) {
      return new Promise(function (res, rej) {
        var t=db.transaction('b',mode), req;
        try{req=fn(t.objectStore('b'));}catch(e){t.abort();rej(e);return;}
        t.oncomplete = function () { res(req ? req.result : undefined); };
        t.onerror = t.onabort = function () { rej(t.error || Error('transaction')); };
      });
    });
  }
  /* SDBAK2 authenticated AES-GCM export; read-only compatibility with SDBAK1 and old JSON. */
  var BK_PASS_KEY='pos.bkpass.wrapped', backupPass='', backupInFlight, backupErr='';
  function bkPass(){return backupPass;}
  function setBkPass(pass){
    if(!READY || STORE_PROBLEM || !dataKey())return false;
    if(!jset(BK_PASS_KEY,String(pass||'')))return false;
    backupPass=String(pass||'');
    return true;
  }
  function isEncBackup(text){return /^SDBAK[12]:/.test(String(text||''));}
  function bkEncrypt(value,pass){return offThread('seal',[value,pass]);}
  function bkDecrypt(text,pass){return offThread('open',[text,pass]).catch(function(e){throw {code:e.message||'broken'};});}

  /* v2.2: one payload for both the phone backup and the exported file. The
     export used to carry only products/sales/purchases/expenses/settings/seq,
     so restoring it silently wiped returns, the ledger, quotes and customers. */
  function payload() {
    return { app: 'soft-dreams-pos', v: 2, at: Date.now(), data: {
      products: S.products, sales: S.sales, purchases: S.purchases, purchaseReturns: S.purchaseReturns,
      expenses: S.expenses, returns: S.returns, quotes: S.quotes, customers: S.customers,
      suppliers: S.suppliers, ledger: S.ledger, shifts: S.shifts, vouchers: S.vouchers,
      employees: S.employees, payroll: S.payroll, advances: S.advances, archives: S.archives,
      holds: S.holds, users: S.users, seq: S.seq, settings: (function(){var o=Object.assign({},S.settings);delete o.bkPass;delete o.sttToken;return o;})()
    } };
  }
  function applyPayload(d,options) {
    var entries=[], next=Object.create(null);
    savedFields.forEach(function(k){
      if(k==='session')return;
      if(!Object.prototype.hasOwnProperty.call(d,k))return;
      next[k]=d[k];
      if(k==='settings'&&!(options&&options.sync)){
        next[k]=Object.assign(defaultSettings(),next[k]||{});delete next[k].bkPass;
        next[k].sttToken=S.settings.sttToken||'';delete next[k].lastBackup;
      }
      var key=storageKey(k), value=next[k];
      if(k==='archives'){ archiveEntriesFor(value||{}).forEach(function(e){entries.push(e);}); archDirty=false; return; }
      if(chunks.has(k)){
        var n=Math.ceil(value.length/CHUNK);
        for(var i=0;i<n;i++)entries.push([chunkName(key,i),value.slice(i*CHUNK,(i+1)*CHUNK)]);
        entries.push([key+'.meta',{n:n,len:value.length}]);
        /* 125: الأجزاء الزيادة من الكتاب القديم بتتفضّى، وإلا الاسترجاع
           بيسيب صفوف قديمة على القرص والاسترجاع بيلمّها تاني */
        var pv=overlay[key+'.meta'], pn2=(pv&&Number(pv.n))||0, mx=n-1;
        try{var rex=new RegExp('^'+String(key).replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'\\.(\\d+)$');
          Object.keys(overlay).forEach(function(kk){var m=rex.exec(kk);if(m&&Number(m[1])>mx)mx=Number(m[1]);});}catch(e){}
        for(var j=n;j<=mx;j++)entries.push([chunkName(key,j),[]]);
      }else entries.push([key,value]);
    });
    if(options&&options.meta)entries.push(['pos.sync.base2',options.meta]);
    return persistAtomic(entries).then(function(){
      Object.keys(next).forEach(function(k){S[k]=next[k];});
      if(Object.prototype.hasOwnProperty.call(next,'products')){touchProducts();productDirty=false;}else if(Object.keys(next).length)bump();
      if(options&&options.meta)syncMeta=options.meta;
    });
  }
  function makeBackup(silent) {
    if(!READY||STORE_PROBLEM||transactionBusy||(!silent&&!can('backups')))return Promise.resolve(null);
    if(backupInFlight)return backupInFlight;
    var pass=bkPass();
    if(!pass){if(!silent)toast('حدد كلمة سر النسخ الاحتياطي الأول');return Promise.resolve(null);}
    backupInFlight=saveBackup('daily',pass).then(function(rec){
      S.settings.lastBackup=todayISO();backupErr='';save(['settings']);
      if(!silent)toast('اتعملت نسخة احتياطية');
      pruneDaily().catch(function(){});return rec;
    }).catch(function(e){backupErr=(e&&e.code)||'fail';if(!silent)toast('مش قادر أعمل نسخة');return null;}).then(function(rec){backupInFlight=null;return rec;});
    return backupInFlight;
  }
  function dailyBackup(){if(!transactionBusy && S.settings.lastBackup!==todayISO())return makeBackup(true);}
  function pruneDaily(){return listBackups().then(function(rows){
    var ids=rows.filter(function(r){return r.tag==='daily'&&r.format===2;}).slice(7).map(function(r){return r.id;});
    if(ids.length)return bkpRun('readwrite',function(st){ids.forEach(function(id){st.delete(id);});});
  });}
  function listBackups(){return bkpRun('readonly',function(st){return st.getAll();}).then(function(list){return (list||[]).sort(function(a,b){return b.at-a.at;});});}
  function saveBackup(tag,pass){
    return bkEncrypt(payload(),pass).then(function(text){
      var rec={id:'bk'+uid(14),at:Date.now(),date:todayISO(),size:text.length,data:text,tag:tag,format:2};
      return bkpRun('readwrite',function(st){return st.put(rec);}).then(function(){return rec;});
    });
  }
  function snapshotNow(tag, fallbackPass) {
    var pass=bkPass()||fallbackPass;
    if(!READY||STORE_PROBLEM||!pass)return Promise.reject({code:'snapshot'});
    return saveBackup(tag||'pre-restore',pass).catch(function(){throw {code:'snapshot'};});
  }
  function readBackup(text,pass){return isEncBackup(text)?(pass?bkDecrypt(text,pass):Promise.reject({code:'nopass'})):Promise.resolve(text);}
  function restoreBackup(id,pass){
    if(!can('backups')||!unlocked())return Promise.reject({code:'denied'});
    if(!id)return Promise.reject({code:'missing'});
    return bkpRun('readonly',function(st){return st.get(id);}).then(function(rec){
      if(!rec||!rec.data)throw {code:'missing'};
      return readBackup(rec.data,pass);
    }).then(function(plain){return applyBackupText(plain,pass);});
  }
  function deliverBackup(name,data){
    try{
      if(window.Android){if(!window.Android.shareFile)throw Error('bridge');window.Android.shareFile(name,data);return true;}
      var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([data],{type:'application/octet-stream'}));a.download=name;a.click();setTimeout(function(){URL.revokeObjectURL(a.href);},10000);return true;
    }catch(e){if(window.__onShareRefused)window.__onShareRefused('backup');return false;}
  }
  function shareBackup(id){
    if(!can('backups')||!unlocked())return Promise.resolve(false);
    return bkpRun('readonly',function(st){return st.get(id);}).then(function(rec){
      if(!rec||!isEncBackup(rec.data)){toast('النسخة القديمة مش مشفرة. صدّر نسخة جديدة الأول.');return false;}
      return deliverBackup('soft-dreams-pos-'+new Date(rec.at).toISOString().slice(0,10)+'.sdbak',rec.data);
    }).catch(function(){toast('النسخة ما اتفتحتش. بياناتك زي ما هي.');return false;});
  }
  function exportAll(){
    if(!can('backups')||!unlocked()||transactionBusy)return Promise.resolve(false);
    var pass=bkPass();if(!READY||STORE_PROBLEM||!pass){toast('حدد كلمة سر النسخ الاحتياطي الأول');return Promise.resolve(false);}
    return saveBackup('export',pass).then(function(rec){
      var ok=deliverBackup('soft-dreams-pos-'+rec.date+'.sdbak',rec.data);
      var und=0;try{(undatedRows()||[]).forEach(function(u){if(!u.mirror)und++;});}catch(e){}
      if(ok){
        if(und)toast('النسخة اتشفرت واتحفظت — بس فيها ' + und + ' صف من غير تاريخ، راجع «صفوف من غير تاريخ» قبل ما تعتمد عليها');
        else toast('النسخة اتشفرت واتحفظت على الموبايل. اختار تطبيق المشاركة لو عايز تبعتها.');
      }
      return ok;
    }).catch(function(){toast('النسخة ما اتحفظتش. الدفاتر ما اتغيرتش.');return false;});
  }
  function applyBackupText(text,pass){
    if(!can('backups')||!unlocked())return Promise.reject({code:'denied'});
    var o,d;
    try{o=JSON.parse(text);d=o.data;
      if(o.app!=='soft-dreams-pos'||!d)throw Error('notbackup');
      if(!Array.isArray(d.products))throw Error('noproducts');
      if(o.v!==undefined&&o.v!==1&&o.v!==2)throw Error('oldversion');
      restoreReport={undated:0,skipped:{},skippedTotal:0};
      var ids=new Set(),goodP=[];
      d.products.forEach(function(p){
        if(p&&typeof p==='object'&&!Array.isArray(p)&&typeof p.id==='string'&&p.id&&typeof p.name==='string'&&!ids.has(p.id)){ids.add(p.id);goodP.push(p);}
        else {restoreReport.skipped.products=(restoreReport.skipped.products||0)+1;restoreReport.skippedTotal++;}
      });
      d.products=goodP;
      var required=['products','sales','purchases','purchaseReturns','expenses','vouchers','seq','settings','ledger','returns','customers'];
      var missing=required.filter(function(k){return !Object.prototype.hasOwnProperty.call(d,k);});
      if(missing.length)return Promise.reject({code:'partial',fields:missing});
      savedFields.forEach(function(k){
        if(k==='session')return;
        if(!Object.prototype.hasOwnProperty.call(d,k)){if(o.v===2||required.indexOf(k)>=0)throw Error('missing field');return;}
        var value=d[k];
        if(Array.isArray(bookDefault(k))){
          if(!Array.isArray(value))throw Error('row field');
        }else if(!value||typeof value!=='object'||Array.isArray(value)){throw Error('field');}
      });
      /* 130: ملف النسخة بيتقبل لو أصله صح ومحتواه مقروء. صف واحد تاريخه
         مش مقروء أو ناقص مش سبب لرفض دفتره كله — بيتجاهل ويتقال عليه. */
      function finite(v){return typeof v==='number'&&Number.isFinite(v);}
      function clean(key,check){
        var rows=d[key];
        if(!Array.isArray(rows)){restoreReport.skipped[key]='missing';return;}
        var seen=new Set(),out=[];
        rows.forEach(function(r){
          if(!r||typeof r!=='object'||Array.isArray(r)||typeof r.id!=='string'||!r.id||seen.has(r.id)){restoreReport.skipped[key]=(restoreReport.skipped[key]||0)+1;restoreReport.skippedTotal++;return;}
          if(check&&!check(r)){restoreReport.skipped[key]=(restoreReport.skipped[key]||0)+1;restoreReport.skippedTotal++;return;}
          seen.add(r.id);out.push(r);
        });
        d[key]=out;
      }
      clean('expenses',function(r){return finite(r.amount);});
      clean('purchases',function(r){return finite(r.total)&&Array.isArray(r.lines);});
      clean('purchaseReturns',function(r){return finite(r.total)&&Array.isArray(r.lines);});
      clean('vouchers',function(r){return finite(r.amount);});
      ['sales','ledger','returns','quotes','customers','employees','users','payroll','advances','holds','shifts','suppliers'].forEach(function(k){clean(k,null);});
      if(d.seq&&typeof d.seq==='object'){Object.keys(d.seq).forEach(function(k){if(!Number.isSafeInteger(d.seq[k])||d.seq[k]<1)d.seq[k]=1;});}
      else d.seq={sale:1,purchase:1,label:1};
    }catch(e){return Promise.reject({code:'broken',why:String((e&&e.message)||e)});}
    if(transactionBusy)return Promise.reject({code:'busy'});
    transactionBusy=true;
    return snapshotNow('pre-restore',pass).then(function(){return applyPayload(d);}).then(function(){
      transactionBusy=false;applyLook();if(window.UI)window.UI.render();
      var sk=restoreReport.skippedTotal||0;
      var und=0;
      try{(undatedRows()||[]).forEach(function(u){if(!u.mirror)und++;});}catch(e){}
      restoreReport.undated=und;
      if(und)toast('اترجعت النسخة — منها ' + und + ' صف من غير تاريخ، هتلاقيهم في «صفوف من غير تاريخ»');
      if(sk)toast('اتجاهل ' + sk + ' صف مش مقروء في النسخة — الباقي اترجع');
      return true;
    },function(e){transactionBusy=false;throw e;});
  }
  function migrateBackups(){return Promise.resolve(0);}
  function reencryptBackups(){return Promise.resolve({ok:true,done:0,bad:0});}
  window.__onJsonPicked=function(text){if(!READY||STORE_PROBLEM||!window.UI)return;if(window.UI.onPickedFile)return window.UI.onPickedFile(text);if(!can('backups'))return;window.UI.askBackupPass(text);};

  window.POS = {
    S: S, esc: esc, uid: uid, num: num, money: money, save: save, toast: toast, sheet: sheet, closeSheet: closeSheet, buildVer: BUILD_VER,
    updateFeed: updFeed, updateCheck: updCheck, updateDownload: updDownload, updatePending: updPending, updateClear: updClear, updateApply: updApply, updateState: updState,
    todayISO: todayISO, fmtDate: fmtDate, fmtTime: fmtTime, inRange: inRange,
    commitProduct:commitProduct, productById: productById, searchProducts:searchProducts, productHasHistory:productHasHistory, hideProducts:hideProducts, matchProduct:function(p,q){return textOf(p).text.indexOf(q)>=0;}, productByCode: productByCode, parseSaleSpeech: parseSaleSpeech, lowStock: lowStock, isLow: isLow, minLevel: minLevel, stockValue: stockValue,
    drawBarcode: drawBarcode, eanComplete: eanComplete, newInternalCode: newInternalCode,
    cartTotals: cartTotals, slowMoving: slowMoving, cmpRows: cmpRows, CMP_MONTHS: CMP_MONTHS, auditAll: auditAll, maintScan: maintScan, maintApply: maintApply, pi: pi, fromPi: fromPi, linePi: linePi, commitSale: commitSale, commitPurchase: commitPurchase, stockMove: stockMove,
    putImage: putImage, imgSrc: imgSrc, thumbSrc: thumbSrc, compressSquare: compressSquare,
    imageData: function (key) { return key ? idbRun('readonly', function (st) { return st.get(key); }).catch(function () { return null; }) : Promise.resolve(null); },
    addLedger: addLedger, qtyOf: qtyOf, removeDoc: removeDoc, addExpense: addExpense, delExpense: delExpense,
    delSale: delSale, adjustStock: adjustStock, ledgerLines: ledgerLines,
    ensureCustomer: ensureCustomer, customerOwed: customerOwed, customerSales: customerSales,
    summaryBetween: summaryBetween, stockMovement: stockMovement, between: between,
    commitReturn: commitReturn, returnedQty: returnedQty, returnsOfSale: returnsOfSale,
    summary: summary, nextNo: nextNo, peekNo: peekNo, normalizeNo: normalizeNo, printInvoice: printInvoice, printLabels: printLabels, invoiceHTMLA4Share: invoiceHTMLA4Share, invMargin: invMargin, paperMmOf: paperMmOf, invoiceHTML: invoiceHTML, invoiceHTML58: invoiceHTML58, invoiceHTML80: invoiceHTML80, invoiceHTMLA4: invoiceHTMLA4, escposBitmap: escposBitmap, escposBytes: escposBytes, printRaster: printRaster, arWords: arWords, invoiceBalance: invoiceBalance,
    applyLook: applyLook, exportAll: exportAll, defaultSettings: defaultSettings, K: K,
    currentShift: currentShift, openShift: openShift, closeShift: closeShift, shiftTotals: shiftTotals,
    productAnalysis: productAnalysis,
    payMethods: payMethods, byNewest: byNewest,
    role: role, isManager: isManager, currentUser: currentUser, currentUserName: currentUserName, permsOf: permsOf, ALL_ACTIONS: ALL_ACTIONS, ACTION_LABELS: ACTION_LABELS, ROLE_LABELS: ROLE_LABELS, createUser: createUser, verifyUser: verifyUser, signInUser: signInUser, setUser: setUser, deleteUser: deleteUser, setUserPassword: setUserPassword, userById: userById, userByName: userByName, sessionToken: sessionToken, setSessionToken: setSessionToken, hasPin: hasPin, setOwnerPin: setOwnerPin, checkOwnerPin: checkOwnerPin, clearOwnerPin: clearOwnerPin, unlockWithPin: unlockWithPin, pinWait: pinWait, can: can, guard: guard, signInManager: signInManager, signOut: signOut, sessionValid: sessionValid, managerLeftDays: managerLeftDays, payMethod: payMethod, payName: payName, payOn: payOn, payTotals: payTotals,
    salePaid: salePaid, saleCredit: saleCredit, saleCreditNet: saleCreditNet, saleReturns: saleReturns, supplierOwed: supplierOwed, voucherBalance: voucherBalance,
    addVoucher: addVoucher, voidSale: voidSale, employeeById: employeeById, saveEmployee: saveEmployee, addAdvance: addAdvance, advanceBalance: advanceBalance, payrollDraft: payrollDraft, payrollCalc: payrollCalc, commitPayroll: commitPayroll, voidPayroll: voidPayroll, payslipHTML: payslipHTML, payrollLinesFor: payrollLinesFor, voidReturn: voidReturn, voidVoucher: voidVoucher, voidPurchase: voidPurchase,
    liveSales: liveSales, liveVouchers: liveVouchers, liveReturns: liveReturns, livePurchases: livePurchases,
    categories:categories,addCategory:addCategory, bulkPriceEdit: bulkPriceEdit, damagedStock: damagedStock, transferCustomerCredit: transferCustomerCredit, commitPurchaseReturn: commitPurchaseReturn, purchaseReturnedQty: purchaseReturnedQty, purchaseReturnsOf: purchaseReturnsOf,
    stockCountRows: stockCountRows, ACCOUNTS: ACCOUNTS, accountName: accountName, accountType: accountType, subAccounts: subAccounts, expenseAccounts: expenseAccounts, addSubAccount: addSubAccount, delSubAccount: delSubAccount, journal:journal,journalDisplay:journalDisplay,journalByAccount: journalByAccount, trialBalance: trialBalance, incomeStatement: incomeStatement, plSplit: plSplit, balanceSheet: balanceSheet, cashFlow: cashFlow, dailyTable: dailyTable, compareRange: compareRange, monthTargetInfo: monthTargetInfo, addDays: addDays, commitStockCount: commitStockCount, priceFor: priceFor, customerTier: customerTier, isDecimalUnit: isDecimalUnit, fmtQty: fmtQty, voucherHTML: voucherHTML, printVoucher: printVoucher, payBlockHTML: payBlockHTML,
    systemPrint:systemPrint,shareText:shareText,lastSharedText:lastSharedText,invoiceCopiesHTML: invoiceCopiesHTML, printInvoiceCopies: printInvoiceCopies, invoiceText: invoiceText, shareInvoice: shareInvoice, copyLabelHTML: copyLabelHTML,
    isCredit: isCredit,
    yearSummary: yearSummary, closeYear: closeYear, periodStart: periodStart, closeDateFor: closeDateFor,
    ver: POS_VER, recovered: function () { return Object.assign({},RECOVERED); }, undated: undatedRows, isRealDate: isRealDate,
    lastRestore: function () { return {undated:restoreReport.undated, skipped:restoreReport.skipped, skippedTotal:restoreReport.skippedTotal}; }, broken: function () { return Object.keys(BROKEN); }, storeProblem: function () { return STORE_PROBLEM; }, saveFailures: function () { return SAVE_FAILED; },
    agingReport: agingReport, logChange: logChange, changeLog: changeLog, clearChangeLog: clearChangeLog,
    setBkPass: setBkPass, snapshotNow: snapshotNow, saveOpeningBalances: saveOpeningBalances, backupState: function () {
      return { last: (S.settings && S.settings.lastBackup) || '', today: todayISO(), hasPass: !!bkPass(), err: backupErr };
    },
    makeBackup: makeBackup, dailyBackup: dailyBackup, listBackups: listBackups, restoreBackup: restoreBackup, shareBackup: shareBackup,
    bkEncrypt: bkEncrypt, bkDecrypt: bkDecrypt, isEncBackup: isEncBackup, bkPass: bkPass, productsPlan: productsPlan, migrateToAtoms: migrateToAtoms, lsUsage: lsUsage, rebuildProducts: rebuildProducts, undoRebuild: undoRebuild, headroom: headroom, localUsage: localUsage, mb: mb, migrateBackups: migrateBackups, reencryptBackups: reencryptBackups, applyBackupText: applyBackupText,
    busy:function(){return transactionBusy;}, unlocked:unlocked,managerUnlocked:managerUnlocked,lockApp:lockApp,
    readSyncMeta:function(){return syncMeta;},
    commitSync:function(data,meta){
      if(transactionBusy||!managerUnlocked())return Promise.resolve(false);
      transactionBusy=true;
      return applyPayload(data,{sync:true,meta:meta}).then(function(){return true;},function(){return false;}).finally(function(){transactionBusy=false;});
    },
    parseImport: parseImport, parseImportText: parseImportText, applyImport: applyImport, loadBook: loadBook, ready: function(){return READY;}, touchProducts:touchProducts,
    arNorm: arNorm, fuzzyProducts: fuzzyProducts, dice: dice,
    encOn: encOn, storeProblem: function () { return STORE_PROBLEM; }, recoverWarn: function () { return RECOVER_WARN; },
    printerById: printerById, defaultPrinter: defaultPrinter, paperOf: paperOf, paperClass: paperClass, askPrinter: askPrinter,
    createQuote: createQuote, quoteToSale: quoteToSale, quoteStatus: quoteStatus, printQuote: printQuote, printHTML: printHTML,
    invoiceHTML: invoiceHTML, applyPaperCSS: applyPaperCSS, paperKey: paperKey, paperMeta: function () { return PAPER_META; }, setInvoicePaper: function (p) { S.settings.invoicePaper = paperKey(p); return save(['settings']); }
  };
})();

/* product-photo.js */
/* Product masters and small previews are intentionally distinct.
   قاعدة ثابتة: صورة الكاميرا أو المعرض مابتترفضش عشان حجمها. بنصغّرها ونضغطها
   لحد ما تدخل في ميزانية الرفع، وأي رفض هنا معناه إن التاجر مش هيعرف يضيف صنف. */
(function(){'use strict';
  var BUDGET=295000;            /* حد الرفع في السيرفر (400,000 حرف data URL) */
  var FLOOR=1200;               /* أقل ضلع طويل بنقبل نوصل له قبل ما نقلل الجودة أكتر */
  function encode(c,q){return new Promise(function(resolve,reject){c.toBlob(function(b){if(b)resolve(b);else reject(Error('encode'));},'image/jpeg',q);});}
  function asUrl(b){return new Promise(function(resolve,reject){var r=new FileReader();r.onload=function(){resolve(r.result);};r.onerror=r.onabort=reject;r.readAsDataURL(b);});}
  function prepare(file){
    if(!file||!file.size)return Promise.reject(Error('empty'));
    var url=URL.createObjectURL(file), img=new Image();
    return new Promise(function(resolve,reject){img.onload=resolve;img.onerror=function(){reject(Error('decode'));};img.src=url;}).then(function(){
      var w=img.naturalWidth,h=img.naturalHeight,long=Math.max(w,h);
      if(!w||!h)throw Error('decode');
      var master=document.createElement('canvas'),thumb=document.createElement('canvas');
      function render(c,edge){var f=Math.min(1,edge/long);c.width=Math.max(1,Math.round(w*f));c.height=Math.max(1,Math.round(h*f));
        var g=c.getContext('2d',{alpha:false});g.imageSmoothingQuality='high';g.fillStyle='#fff';g.fillRect(0,0,c.width,c.height);g.drawImage(img,0,0,c.width,c.height);}
      render(thumb,320);
      /* 1) الأبعاد اللي بنجربها: من 2000 لتحت، وبعدين جودة أقل لو لسه فوق الميزانية.
         2) آخر حل: ننزل لحد FLOOR بجودة .70 — وبعد كده برضه بنقبل الملف بدل ما نرفضه. */
      var edges=[];[2000,1800,1600,1400,1200].forEach(function(n){var e=Math.min(n,long);if(!edges.includes(e))edges.push(e);});
      var qualities=[.90,.85,.80,.75,.70];
      var plan=[];
      edges.forEach(function(e){qualities.forEach(function(q){plan.push([e,q]);});});
      function attempt(i){
        if(i>=plan.length)return null;
        var edge=plan[i][0],q=plan[i][1];
        render(master,edge);
        return encode(master,q).then(function(b){
          if(b.size>BUDGET)return attempt(i+1);
          return Promise.all([asUrl(b),encode(thumb,.72).then(asUrl)]).then(function(r){
            return {url:r[0],thumb:r[1],width:master.width,height:master.height,quality:q,bytes:b.size,
              small:long<1600,downscaled:long>Math.max(master.width,master.height)};
          });
        });
      }
      return attempt(0).then(function(res){
        if(res)return res;
        /* شبكة أمان أخيرة: أصغر أبعاد بأقل جودة، ومقبول مهما كان الحجم */
        render(master,Math.min(long,FLOOR));
        return encode(master,.62).then(function(b){return Promise.all([asUrl(b),encode(thumb,.72).then(asUrl)]).then(function(r){
          return {url:r[0],thumb:r[1],width:master.width,height:master.height,quality:.62,bytes:b.size,small:long<1600,downscaled:true,lastResort:true};
        });});
      });
    }).finally(function(){URL.revokeObjectURL(url);});
  }
  function fitUpload(raw){
    if(/^data:image\/(?:jpeg|png|webp);base64,/i.test(raw)&&raw.length<=399000)return Promise.resolve(raw);
    return fetch(raw).then(function(r){return r.blob();}).then(prepare).then(function(r){return r.url;});
  }
  window.SDProductPhoto={prepare:prepare,fitUpload:fitUpload,budget:BUDGET};
})();

/* photo-enhance.js */
/* تكبير الصور الصغيرة بجودة عالية على الموبايل، بدون إنترنت وبدون أي خدمة مدفوعة.
   Lanczos3 للتكبير، تنضيف خفيف لو الأصل فيه بكسلة، وتوضيح حواف (unsharp). */
(function () {
  'use strict';
  function lanczos(x, a) {
    a = a || 3;
    if (x === 0) return 1;
    if (x <= -a || x >= a) return 0;
    var p = Math.PI * x;
    return a * Math.sin(p) * Math.sin(p / a) / (p * p);
  }
  function weights(src, dst) {
    var out = [], scale = src / dst, sup = 3 * (scale < 1 ? 1 : scale), i, j, k;
    for (i = 0; i < dst; i++) {
      var c = (i + 0.5) * scale - 0.5, lo = Math.ceil(c - sup), hi = Math.floor(c + sup), ws = [], sum = 0;
      for (j = lo; j <= hi; j++) {
        var v = lanczos((j - c) / (scale < 1 ? 1 : scale), 3);
        if (v) { ws.push([Math.min(src - 1, Math.max(0, j)), v]); sum += v; }
      }
      for (k = 0; k < ws.length; k++) ws[k][1] /= sum;
      out.push(ws);
    }
    return out;
  }
  function resize(src, sw, sh, dw, dh) {
    var out = new Uint8ClampedArray(dw * dh * 4), wx = weights(sw, dw), wy = weights(sh, dh),
      tmp = new Float32Array(dw * sh * 4), x, y, k, c, i, j, ws, r, g, b, al;
    for (y = 0; y < sh; y++) {
      for (x = 0; x < dw; x++) {
        ws = wx[x]; r = 0; g = 0; b = 0; al = 0;
        for (k = 0; k < ws.length; k++) { i = (y * sw + ws[k][0]) * 4; c = ws[k][1]; r += src[i] * c; g += src[i + 1] * c; b += src[i + 2] * c; al += src[i + 3] * c; }
        j = (y * dw + x) * 4; tmp[j] = r; tmp[j + 1] = g; tmp[j + 2] = b; tmp[j + 3] = al;
      }
    }
    for (x = 0; x < dw; x++) {
      for (y = 0; y < dh; y++) {
        ws = wy[y]; r = 0; g = 0; b = 0; al = 0;
        for (k = 0; k < ws.length; k++) { j = (ws[k][0] * dw + x) * 4; c = ws[k][1]; r += tmp[j] * c; g += tmp[j + 1] * c; b += tmp[j + 2] * c; al += tmp[j + 3] * c; }
        i = (y * dw + x) * 4; out[i] = r; out[i + 1] = g; out[i + 2] = b; out[i + 3] = al;
      }
    }
    return out;
  }
  /* تنضيف خفيف: وسيط على شكل + بيدمج بنسبة amount بس، عشان الحواف متضعفش */
  function denoise(src, w, h, amount) {
    var out = new Uint8ClampedArray(src), x, y, c, i, v;
    for (y = 0; y < h; y++) {
      for (x = 0; x < w; x++) {
        i = (y * w + x) * 4;
        for (c = 0; c < 3; c++) {
          v = [src[i + c], src[(y * w + Math.max(0, x - 1)) * 4 + c], src[(y * w + Math.min(w - 1, x + 1)) * 4 + c],
               src[(Math.max(0, y - 1) * w + x) * 4 + c], src[(Math.min(h - 1, y + 1) * w + x) * 4 + c]].sort(function (a, b) { return a - b; });
          out[i + c] = src[i + c] + (v[2] - src[i + c]) * amount;
        }
      }
    }
    return out;
  }
  function blur(src, w, h, r) {
    var tmp = new Float32Array(w * h * 3), out = new Uint8ClampedArray(src), k = Math.ceil(r), sig = r / 2 || 0.5, ws = [], sum = 0, d, q, x, y, c, acc, v;
    for (d = -k; d <= k; d++) { v = Math.exp(-(d * d) / (2 * sig * sig)); ws.push(v); sum += v; }
    for (q = 0; q < ws.length; q++) ws[q] /= sum;
    for (y = 0; y < h; y++) for (x = 0; x < w; x++) for (c = 0; c < 3; c++) {
      acc = 0;
      for (d = -k; d <= k; d++) acc += src[(y * w + Math.min(w - 1, Math.max(0, x + d))) * 4 + c] * ws[d + k];
      tmp[(y * w + x) * 3 + c] = acc;
    }
    for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
      var i = (y * w + x) * 4;
      for (c = 0; c < 3; c++) {
        acc = 0;
        for (d = -k; d <= k; d++) acc += tmp[(Math.min(h - 1, Math.max(0, y + d)) * w + x) * 3 + c] * ws[d + k];
        out[i + c] = acc;
      }
    }
    return out;
  }
  function unsharp(src, w, h, r, amount, thr) {
    var b = blur(src, w, h, r), out = new Uint8ClampedArray(src), i, c, diff;
    for (i = 0; i < src.length; i += 4) for (c = 0; c < 3; c++) {
      diff = src[i + c] - b[i + c];
      if (Math.abs(diff) >= thr) out[i + c] = Math.min(255, Math.max(0, src[i + c] + diff * amount));
    }
    return out;
  }
  function canvasOf(data, w, h) {
    var cv = document.createElement('canvas'); cv.width = w; cv.height = h;
    cv.getContext('2d').putImageData(new ImageData(data, w, h), 0, 0);
    return cv;
  }
  function jpeg(cv, q) {
    return new Promise(function (res, rej) {
      cv.toBlob(function (b) { if (b) res(b); else rej(Error('encode')); }, 'image/jpeg', q);
    });
  }
  function asUrl(blob) {
    return new Promise(function (res, rej) {
      var r = new FileReader();
      r.onload = function () { res(r.result); };
      r.onerror = r.onabort = rej;
      r.readAsDataURL(blob);
    });
  }
  var BUDGET = 295000;
  /* الأصل الكبير مش محتاج تحسين؛ بيرجع null عشان الواجهة تقول للمستخدم إنه كبير كفاية */
  function needs(dataUrl) {
    return new Promise(function (res) {
      var img = new Image();
      img.onload = function () { res(Math.max(img.naturalWidth, img.naturalHeight) < 1600); };
      img.onerror = function () { res(false); };
      img.src = dataUrl;
    });
  }
  function run(dataUrl) {
    var t0 = Date.now(), img = new Image();
    return new Promise(function (res, rej) {
      img.onload = res; img.onerror = function () { rej(Error('decode')); };
      img.src = dataUrl;
    }).then(function () {
      var sw = img.naturalWidth, sh = img.naturalHeight, long = Math.max(sw, sh);
      if (!sw || !sh || sw * sh > 12000000) throw Error('size');
      if (long >= 1600) return null;
      var target = Math.min(1600, Math.max(long, Math.round(long * 4)));
      var scale = target / long, dw = Math.max(1, Math.round(sw * scale)), dh = Math.max(1, Math.round(sh * scale));
      var cv = document.createElement('canvas'); cv.width = sw; cv.height = sh;
      cv.getContext('2d').drawImage(img, 0, 0);
      var src = cv.getContext('2d').getImageData(0, 0, sw, sh).data;
      if (long < 500) src = denoise(src, sw, sh, 0.35);
      var up = resize(src, sw, sh, dw, dh);
      up = unsharp(up, dw, dh, 1.0, 0.6, 3);
      var master = canvasOf(up, dw, dh);
      var tw = Math.round(dw * Math.min(1, 320 / Math.max(dw, dh))), th = Math.round(dh * Math.min(1, 320 / Math.max(dw, dh)));
      var thumbCv = document.createElement('canvas'); thumbCv.width = tw; thumbCv.height = th;
      thumbCv.getContext('2d').drawImage(master, 0, 0, tw, th);
      var qs = [0.90, 0.85, 0.80, 0.75];
      function tryQ(i) {
        if (i >= qs.length) return Promise.reject(Error('budget'));
        return jpeg(master, qs[i]).then(function (b) {
          if (b.size > BUDGET) return tryQ(i + 1);
          return Promise.all([asUrl(b), jpeg(thumbCv, 0.72).then(asUrl)]).then(function (r) {
            return { url: r[0], thumb: r[1], width: dw, height: dh, bytes: b.size, quality: qs[i], ms: Date.now() - t0, from: { width: sw, height: sh } };
          });
        });
      }
      return tryQ(0);
    });
  }
  window.SDPhotoEnhance = { run: run, needs: needs, budget: BUDGET };
})();

/* zoom.js */
/* Product photos only. The gallery still swipes normally outside the viewer. */
(function () {
  'use strict';
  var viewer, stage, photo, reset, indicator, trigger, route;
  var scale=1, floor=1, x = 0, y = 0, gesture, lastTap, bodyOverflow, oldRootInert;
  var clamp = function (v,min,max) { return Math.max(min,Math.min(max,v)); };
  function point(t) {
    var r = stage.getBoundingClientRect();
    return { x:t.clientX-r.left-r.width/2, y:t.clientY-r.top-r.height/2 };
  }
  function distance(a,b) { return Math.hypot(a.x-b.x,a.y-b.y); }
  function middle(a,b) { return {x:(a.x+b.x)/2,y:(a.y+b.y)/2}; }
  function paint() {
    var dpr=window.devicePixelRatio||1;
    var w=photo.naturalWidth/dpr,h=photo.naturalHeight/dpr;
    floor=Math.min(1,stage.clientWidth/(w||1),stage.clientHeight/(h||1));
    var bx = Math.max(0,(w*scale-stage.clientWidth)/2), by = Math.max(0,(h*scale-stage.clientHeight)/2);
    x = clamp(x,-bx,bx); y = clamp(y,-by,by);
    photo.style.width = w+'px'; photo.style.height = h+'px';
    photo.style.transform = 'translate3d('+x+'px,'+y+'px,0) scale('+scale+')';
    indicator.textContent = Math.round(scale*100)+'%';
    reset.disabled=scale===1;
  }
  function fit(){paint();scale=floor;x=y=0;paint();}
  function actual(){scale=1;x=y=0;paint();}
  function zoom(next, from, to) {
    next=clamp(next,floor,4);
    x = to.x-(from.x-x)*next/scale; y = to.y-(from.y-y)*next/scale;
    scale = next; paint();
  }
  function cleanup() {
    if (!viewer) return;
    viewer.remove(); viewer = null; gesture = lastTap = null;
    document.body.style.overflow = bodyOverflow;
    var root = document.getElementById('root');
    if (root) root.inert = oldRootInert;
    if (trigger && trigger.isConnected) trigger.focus({preventScroll:true});
  }
  function close() {
    if (!viewer) return;
    cleanup();
    if (history.state && history.state.sdPhotoViewer && location.hash === route) history.back();
  }
  function open(el) {
    var src = el.querySelector('img');
    if (viewer || !src || !src.complete || !src.naturalWidth) return false;
    trigger = el; route = location.hash;
    try { history.pushState({sdPhotoViewer:true},'',location.href); } catch (e) { }
    viewer = document.createElement('div'); viewer.className = 'sd-zoom';
    viewer.setAttribute('role','dialog'); viewer.setAttribute('aria-modal','true'); viewer.setAttribute('aria-label','عرض صورة المنتج');
    viewer.innerHTML = '<header class="sd-zoom-bar"><button type="button" data-z="close" aria-label="اغلق الصورة">×</button><span>صورة المنتج</span><span dir="ltr" data-z="value">100%</span></header>' +
      '<div class="sd-zoom-stage"><img draggable="false" alt="صورة المنتج"></div>' +
      '<footer class="sd-zoom-controls"><div><button type="button" data-z="plus" aria-label="كبّر الصورة">+</button><button type="button" data-z="minus" aria-label="صغّر الصورة">−</button><button type="button" data-z="actual">الحجم الأصلي</button><button type="button" data-z="fit">ملاءمة الشاشة</button></div><small>كبّر بصباعين أو دوس مرتين. اسحب الصورة وهي مكبّرة.</small></footer>';
    bodyOverflow = document.body.style.overflow; document.body.style.overflow = 'hidden';
    var root = document.getElementById('root'); oldRootInert = !!(root && root.inert); if(root) root.inert = true;
    document.body.appendChild(viewer);
    stage = viewer.querySelector('.sd-zoom-stage'); photo = stage.firstElementChild;
    reset=viewer.querySelector('[data-z="actual"]'); indicator = viewer.querySelector('[data-z="value"]');
    var mine = photo; photo.onload = function () { if(viewer&&photo===mine)actual(); };
    scale=1; x=y=0; photo.src = src.currentSrc || src.src;
    viewer.addEventListener('click',function (e) {
      var b=e.target.closest('[data-z]'); if(!b) return;
      var op=b.getAttribute('data-z'), center={x:0,y:0};
      if(op==='close') close(); else if(op==='fit')fit();else if(op==='actual')actual();
      else if(op==='plus') zoom(scale*1.5,center,center); else if(op==='minus') zoom(scale/1.5,center,center);
    });
    stage.addEventListener('dblclick',function(e) {
      if(lastTap && Date.now()-lastTap.at<400) return;
      if(scale>1)actual();else { var p=point(e); zoom(2,p,p); }
    });
    viewer.querySelector('[data-z="close"]').focus({preventScroll:true});
    paint(); return true;
  }
  function start(touches, afterPinch) {
    if (touches.length >= 2) {
      var a=point(touches[0]), b=point(touches[1]);
      gesture={mode:'pinch', midpoint:middle(a,b), distance:Math.max(1,distance(a,b))}; lastTap=null;
    } else if (touches.length===1) {
      gesture={mode:'pan', prev:point(touches[0]), tap:!afterPinch, origin:point(touches[0])};
    }
  }
  document.addEventListener('touchstart',function(e) {
    if (!e.target.closest) return;
    if (!viewer && e.touches.length>=2) {
      var el=e.target.closest('[data-photo-zoom]'); if (!el || !open(el)) return;
    } else if (!viewer || (!stage.contains(e.target) && !gesture)) return;
    e.preventDefault(); start(e.touches,false);
  },{passive:false});
  document.addEventListener('touchmove',function(e) {
    if (!viewer || !gesture) return;
    e.preventDefault();
    if (e.touches.length>=2) {
      if (gesture.mode!=='pinch') start(e.touches,false);
      var a=point(e.touches[0]),b=point(e.touches[1]), d=Math.max(1,distance(a,b)), m=middle(a,b);
      zoom(scale*d/gesture.distance,gesture.midpoint,m); gesture.midpoint=m;gesture.distance=d;
    } else if (e.touches.length===1 && gesture.mode==='pan') {
      var p=point(e.touches[0]);
      if (distance(p,gesture.origin)>8) gesture.tap=false;
      if(scale>floor) { x+=p.x-gesture.prev.x;y+=p.y-gesture.prev.y;paint(); }
      gesture.prev=p;
    }
  },{passive:false});
  document.addEventListener('touchend',function(e) {
    if (!viewer || !gesture) return;
    e.preventDefault();
    if(e.touches.length){start(e.touches,true);return;}
    if(gesture.mode==='pan' && gesture.tap){
      var p=gesture.prev, now=Date.now();
      if(lastTap && now-lastTap.at<340 && distance(p,lastTap.p)<36){
        if(scale>1)actual();else zoom(2,p,p);
        lastTap=null;
      } else lastTap={at:now,p:p};
    } else lastTap=null;
    gesture=null;
  },{passive:false});
  document.addEventListener('touchcancel',function(){gesture=lastTap=null;});
  document.addEventListener('click',function(e) { var b=e.target.closest && e.target.closest('[data-photo-zoom]'); if (b) open(b); });
  document.addEventListener('keydown',function(e) { if (viewer && e.key==='Escape') {e.preventDefault();close();} });
  window.addEventListener('popstate',cleanup);
  window.addEventListener('hashchange',function(){if (viewer && location.hash!==route) cleanup();});
  window.addEventListener('resize',function(){if(viewer)paint();});
})();

/* manual.js */
/* Soft Dreams POS — دليل الاستخدام. نفس المحتوى اللي بيطلع في التطبيق وبيطلع في ملف الدليل. */
(function () {
  'use strict';
  window.MANUAL = {
    title: 'دليل استخدام سوفت دريمز — حسابات',
    sub: 'كل شاشة وكل خطوة بالعربي — من أول تركيب التطبيق لحد إقفال السنة',
    chapters: [
      { id: 'install', title: 'تركيب التطبيق على الموبايل', what: 'التطبيق ملف واحد بيتنقل على الموبايل وبيشتغل من غير نت. كل البيانات بتتخزن على الموبايل نفسه.',
        steps: ['انقل ملف التطبيق (SoftDreamsPOS.apk) للموبايل بالكابل أو بالواتساب أو بالبلوتوث.',
          'افتح الملف من شاشة التنزيلات في الموبايل.',
          'لو الموبايل سأل عن السماح بالتركيب من مصدر غير معروف، اضغط «سماح» ثم «تركيب».',
          'افتح التطبيق، واكتب اسم المحل ورقم التليفون والعنوان في الإعدادات — دي اللي بتطبع على الفاتورة.',
          'اختار العملة (ج.م) واختار شكل الألوان، واضغط حفظ.'],
        note: 'التطبيق بيشتغل بدون إنترنت. الإنترنت مطلوب بس للمزامنة مع الكمبيوتر ولمزامنة حساب المدير.' },
      { id: 'printer', title: 'ضبط الطابعة', what: 'التطبيق بيطبع على أي طابعة متوصلة بالموبايل من خلال طباعة أندرويد نفسها، وبيجهّز الورقة بالمقاس اللي تختاره.',
        steps: ['وصّل الطابعة بالموبايل: طابعة بلوتوث من إعدادات البلوتوث، أو طابعة واي فاي من إعدادات الواي فاي، أو طابعة USB بوصلة OTG.',
          'افتح «المزيد» ثم «الطابعات».',
          'اختار نوع الورق: حراري 58 مم، حراري 80 مم، ملصقات باركود، أو A4.',
          'اضغط «تجربة طباعة» وشوف الورقة طلعت بالمقاس الصح.',
          'لو الورقة طلعت صغيرة أوي أو الكلام مقطوع، غيّر المقاس وجرب تاني.'],
        note: 'الطباعة بتفتح شاشة الطباعة بتاعة أندرويد، وفيها تختار الطابعة. التطبيق بيفتكر اختيارك بعد كده.' },
      { id: 'first-sale', title: 'أول عملية بيع', what: 'شاشة البيع هي أول شاشة في التطبيق.',
        steps: ['اضغط على المنتج من الشبكة، أو امسح الباركود بكاميرا الموبايل، أو اتكلم في الميكروفون واكتب اسم المنتج بصوتك.',
          'عدّل الكمية بالزائد والناقص، أو اضغط على السعر لو عايز تغيّره للسطر ده.',
          'اختار قطاعي أو جملة من الزرار اللي فوق المنتجات.',
          'لو العميل قديم اختار اسمه من خانة العميل، ولو جديد اكتب اسمه وتليفونه.',
          'اضغط «تحصيل وطباعة»، اختار طريقة الدفع (كاش، فيزا، انستاباي، فودافون كاش، تحويل، آجل)، واكتب المبلغ اللي استلمته لو العميل دفع جزء.',
          'الفاتورة بتتطبع نسختين: نسخة العميل ونسخة المحل.'],
        note: 'مفيش حفظ مطلوب: أول ما تضغط تحصيل، الفاتورة بتتحفظ في الحسابات والجرد في نفس اللحظة.' },
      { id: 'first-purchase', title: 'أول عملية شراء', what: 'شراء البضاعة من الموردين بيتسجل من «المزيد» ثم «شراء بضاعة».',
        steps: ['اختار المورد أو اكتب اسمه، واكتب رقم فاتورة المورد والتاريخ.',
          'اضغط «ضيف صنف» واختار المنتج، واكتب الكمية وسعر الشراء. لو المنتج جديد، ضيفه من نفس الشاشة.',
          'راجع الإجمالي، ثم اضغط «حفظ الفاتورة».',
          'المخزون بيزيد في نفس اللحظة، والمبلغ بيتسجل على حساب المورد (مستحق عليه) أو على الخزنة لو دفعت كاش.'],
        note: 'فاتورة الشراء بتزوّد المخزون وبتحدّث متوسط التكلفة، عشان الربح يطلع صح بعد كده.' },
      { id: 'shift', title: 'إقفال الوردية والدرج', what: 'الوردية بتبدأ برصيد في الدرج، وبتنتهي بعدّ الدرج ومقارنته.',
        steps: ['افتح «المزيد» ثم «الوردية والدرج» واضغط «بدء وردية»، واكتب النقدية اللي في الدرج في الأول.',
          'اشتغل عادي طول اليوم.',
          'آخر اليوم اضغط «إقفال الوردية»، واكتب النقدية اللي عدّيتها فعلاً في الدرج.',
          'التطبيق هيقولك الفرق بين المفروض والموجود، والفرق بيتسجل باسم المستخدم المسؤول.'],
        note: 'لو الدرج فيه فرق، سجّله زي ما هو — التطبيق بيسجله في الحسابات ولا يخفي الفرق.' },
      { id: 'year', title: 'الإقفال السنوي', what: 'الإقفال السنوي بيقفل سنة كاملة ويحوّل أرباحها لرصيد افتتاحي للسنة الجديدة.',
        steps: ['راجع التقارير الأول: قائمة الدخل والميزانية والميزان.',
          'افتح «المزيد» ثم «الإقفال السنوي»، واختار تاريخ الإقفال (31 ديسمبر هو الافتراضي).',
          'شوف ملخص السنة اللي هيظهر، واضغط «إقفال السنة».',
          'السنة المقفولة بتتحول لأرشيف للقراءة فقط، والسنة الجديدة بتبدأ بأرصدة افتتاحية.'],
        note: 'الإقفال مش بيمسح حاجة. أرشيف السنة القديمة بيفضل موجود وبيتقري في أي وقت.' },
      { id: 'backup', title: 'النسخ الاحتياطي والاستعادة', what: 'التطبيق بيعمل نسخة من نفسه كل يوم لوحده، وبيحتفظ بآخر 7 نسخ.',
        steps: ['افتح «المزيد» ثم «النسخ الاحتياطية» وشوف النسخ اللي موجودة وتاريخها.',
          'اضغط «نسخة جديدة» لو عايز تعمل نسخة في اللحظة دي قبل أي تعديل كبير.',
          'عشان تحتفظ بالنسخة بره الموبايل، اضغط «مشاركة» وابعتها لنفسك على واتساب أو جوجل درايف.',
          'لو الموبايل اتغير، ركّب التطبيق على الجديد وافتح «النسخ الاحتياطية» ثم «استعادة» واختار الملف.'],
        note: 'النسخة بتتحفظ على الموبايل نفسه. لو الموبايل ضاع أو اتكسر، النسخة اللي بعتها على واتساب هي اللي هترجع بيه الشغل.' },
      { id: 'users', title: 'المستخدمين وكلمات السر', what: 'كل واحد بيشتغل على التطبيق ليه اسم وكلمة سر، والصلاحيات بتحدد هو يشوف ويعدّل إيه.',
        steps: ['افتح «المزيد» ثم «المستخدمين والصلاحيات».',
          'اضغط «ضيف مستخدم»، واكتب الاسم، واختار الوظيفة: مبيعات، محاسب، مدير، أو صلاحيات مخصصة.',
          'اكتب كلمة سر للمستخدم، واضغط حفظ. كلمة السر بتتخزن مشفرة على الموبايل، ومحدش يقدر يقراها.',
          'كل مستخدم بيدخل بكلمة سره، واسمه بيتسجل على كل فاتورة وكل حركة بيعملها.'],
        note: 'ضيف المستخدم من غير إنترنت. الدخول والخروج وكلمات السر كلها على الموبايل.' },
      { id: 'import', title: 'استيراد المنتجات من إكسل', what: 'لو عندك منتجاتك في ملف إكسل من برنامج تاني، التطبيق بيقراها ويوريك قبل ما يحفظ.',
        steps: ['افتح «المزيد» ثم «استيراد منتجات من Excel».',
          'اختار ملف الإكسل أو CSV من الموبايل.',
          'التطبيق بيوريك الأعمدة اللي فهمها والأعمدة اللي تجاهلها والصفوف اللي رفضها، وسبب الرفض.',
          'راجع الأرقام، وبعدين اضغط «استيراد».'],
        note: 'التواريخ بتتحفظ زي ما هي مكتوبة في الملف، والتكلفة اللي مكتوبة 1 (يعني مش متسجلة) بتتسجل فاضية مش بتتحول لرقم غلط.' },
      { id: 'sync', title: 'المزامنة مع الكمبيوتر', what: 'المزامنة بتنقل الفواتير والحركات بين الموبايل والكمبيوتر، وبتشتغل لما يكون فيه إنترنت.',
        steps: ['افتح «المزيد» ثم «المزامنة مع الكمبيوتر».',
          'سجّل دخول المدير أول مرة، لأن المزامنة بتحتاج حساب المدير.',
          'اضغط «مزامنة الآن». التطبيق بيرفع اللي جديد عنده وينزّل اللي جديد عند الكمبيوتر.',
          'لو مفيش إنترنت، بيقولك إنه هيستنى، والبيع بيكمل عادي.'],
        note: 'البيع ما بيستناش المزامنة أبداً. لو النت قطع، الفواتير بتتخزن على الموبايل وتترفع أول ما يرجع.' },
      { id: 'payroll', title: 'الرواتب', what: 'الموظفين والرواتب والسلف كلها جوه التطبيق، وبتتسجل في الحسابات.',
        steps: ['افتح «المزيد» ثم «الموظفين» وضيف كل موظف براتبه.',
          'لو الموظف خد سلفة، سجّلها من شاشة الموظف.',
          'في آخر الشهر افتح «مسير الرواتب»، راجع الحضور والغياب والسلف، واضغط «صرف الرواتب».',
          'الرواتب بتتسجل في حساب الرواتب المستحقة والدرج أو البنك.'],
        note: 'لو غلطت في مسير، اعمله إلغاء بقيد عكسي — المسير الأصلي بيفضل في الأرشيف.' },
      { id: 'reports', title: 'التقارير والحسابات', what: 'كل الأرقام بتطلع من دفتر واحد، فمفيش رقمين مختلفين لنفس الحاجة.',
        steps: ['«التقارير» فيها المبيعات والأرباح والأصناف الأكثر بيعاً واليومية.',
          '«الحسابات» فيها دفتر اليومية ودليل الحسابات وميزان المراجعة وقائمة الدخل والميزانية.',
          'اختار الفترة اللي عايزها من التاريخ، واطبع التقرير أو شاركه على واتساب.',
          'لو الميزان مش متوازن، التقرير بيقولك إن الدفاتر مش متوازنة وبيطبع الفرق — مش بيدّي رقم شكله حلو وهو غلط.'],
        note: 'قائمة الدخل هي مصدر الربح الوحيد في التطبيق. أي شاشة بتقول ربح، بترجع لنفس الرقم.' }
    ],
    screens: {
      pos: { title: 'شاشة البيع', lines: ['اضغط المنتج أو امسح الباركود أو اتكلم في الميكروفون.', 'الميكروفون بيكتب اسم المنتج بصوتك، ولو طلع منتج واحد بيضيفه للفاتورة على طول.', 'زرار قطاعي/جملة بيغيّر سعر السطر.', 'الفاتورة بتتحفظ أول ما تضغط تحصيل وطباعة.'], ch: 'first-sale' },
      stock: { title: 'المخزون', lines: ['كل منتج وكميته وسعره. الأزرار اللي فوق بتفلتر: الكل، خلص، قرب يخلص.', 'اضغط منتج عشان تعدّل بياناته أو صورته أو باركوده.', 'الميكروفون والماسح بيشتغلوا في خانة البحث هنا كمان.'], ch: 'first-purchase' },
      invoices: { title: 'الفواتير', lines: ['كل فاتورة بيع اتعملت، بالتاريخ والمبلغ وطريقة الدفع.', 'اضغط فاتورة عشان تشوفها وتطبعها أو تشاركها على واتساب.', 'لو محتاج تلغي فاتورة، افتحها واضغط «إلغاء» — الفاتورة الأصلية بتفضل، وبيتسجل قيد عكسي.'], ch: 'first-sale' },
      accounts: { title: 'الحسابات', lines: ['دفتر اليومية ودليل الحسابات وميزان المراجعة وقائمة الدخل والميزانية.', 'بتختار الفترة من التاريخ اللي فوق.', 'كل رقم هنا جاي من نفس الدفتر، ومفيش تعديل بيمسح حركة قديمة.'], ch: 'reports' },
      more: { title: 'المزيد', lines: ['كل الشاشات اللي مش في الشريط السفلي.', 'لو مش لاقي حاجة، هي هنا.'], ch: 'reports' },
      buy: { title: 'شراء بضاعة', lines: ['بتسجل فاتورة المورد: الأصناف والكميات وأسعار الشراء.', 'المخزون بيزيد والمبلغ بيتسجل على المورد.', 'لو المنتج مش موجود في التطبيق، ضيفه من نفس الشاشة.'], ch: 'first-purchase' },
      expenses: { title: 'المصاريف', lines: ['كل مصروف بره البضاعة: إيجار، كهربا، مواصلات، صيانة.', 'اكتب المبلغ والبيان، واختار طلع من الدرج ولا من البنك.', 'المصروف بيتسجل في قائمة الدخل على طول.'], ch: 'reports' },
      settings: { title: 'الإعدادات', lines: ['اسم المحل والتليفون والعنوان ورقم الضريبة — دي اللي بتطبع على الفاتورة.', 'العملة والألوان والخط.', 'كلام الفوتر اللي بيتطبع آخر كل فاتورة.'], ch: 'install' },
      printers: { title: 'الطابعات', lines: ['اختار مقاس الورق: حراري 58، حراري 80، ملصقات، أو A4.', 'اضغط تجربة طباعة وشوف الورقة طلعت صح.', 'الطابعة نفسها بتتختار من شاشة الطباعة بتاعة أندرويد.'], ch: 'printer' },
      product: { title: 'بيانات المنتج', lines: ['الاسم والباركود والوحدة والتكلفة وسعر القطاعي وسعر الجملة.', 'الكمية بتتحسب من الحركات، مش رقم بتكتبه بإيدك.', 'صورة المنتج بتظهر في شاشة البيع عشان تلاقيه بسرعة.'], ch: 'first-purchase' },
      invoice: { title: 'الفاتورة', lines: ['تفاصيل الفاتورة والدفع والباقي.', 'اطبع نسخة العميل أو نسخة المحل، أو ابعتها واتساب.', 'الإلغاء بيعمل قيد عكسي، والأصل بيفضل في الأرشيف.'], ch: 'first-sale' },
      return: { title: 'مرتجع بيع', lines: ['اختار الفاتورة الأصلية، واختار الأصناف اللي رجعت.', 'المخزون بيرجع، والفلوس بترجع للعميل أو بتتخصم من اللي عليه.', 'المرتجع بيتسجل بحركة عكسية، مفيش مسح.'], ch: 'first-sale' },
      reports: { title: 'التقارير', lines: ['المبيعات والأرباح والأصناف واليومية والمقارنة.', 'اختار الفترة من التاريخ.', 'اطبع أو شارك على واتساب.'], ch: 'reports' },
      backups: { title: 'النسخ الاحتياطية', lines: ['نسخة تلقائية كل يوم، وآخر 7 نسخ محفوظة.', 'شارك النسخة على واتساب أو درايف عشان تبقى بره الموبايل.', 'الاستعادة بترجّع نسخة كاملة.'], ch: 'backup' },
      import: { title: 'استيراد منتجات', lines: ['اختار ملف إكسل أو CSV.', 'التطبيق بيوريك الأعمدة اللي فهمها والصفوف اللي رفضها قبل أي حفظ.', 'التواريخ بتتحفظ زي ما هي مكتوبة.'], ch: 'import' },
      yearclose: { title: 'الإقفال السنوي', lines: ['اختار تاريخ الإقفال وشوف ملخص السنة قبل ما تأكد.', 'بعد الإقفال السنة بتتحول لأرشيف للقراءة فقط.', 'السنة الجديدة بتبدأ بأرصدة افتتاحية.'], ch: 'year' },
      shifts: { title: 'الوردية والدرج', lines: ['ابدأ وردية برصيد الدرج.', 'اقفل الوردية بعدّ النقدية الفعلية.', 'الفرق بيتسجل باسم المستخدم.'], ch: 'shift' },
      pay: { title: 'التحصيل', lines: ['اختار طريقة الدفع واكتب المبلغ اللي استلمته.', 'لو العميل دفع جزء، الباقي بيتسجل عليه آجل.', 'بعد التحصيل بتتطبع نسختين.'], ch: 'first-sale' },
      login: { title: 'دخول المدير', lines: ['حساب المدير بيفتح الصلاحيات الكاملة والمزامنة.', 'بعد 5 محاولات غلط بيتقفل 5 دقايق.', 'الدخول بيفضل شغال 30 يوم على نفس الموبايل.'], ch: 'users' },
      sync: { title: 'المزامنة', lines: ['بتنقل الفواتير والحركات بين الموبايل والكمبيوتر.', 'محتاجة إنترنت وحساب مدير.', 'البيع ما بيستناش المزامنة أبداً.'], ch: 'sync' },
      count: { title: 'جرد المخزون', lines: ['اكتب الكمية اللي عدّيتها فعلاً لكل منتج.', 'التطبيق بيحسب الفرق ويوريك قيمته.', 'الموافقة على الجرد بتسجل حركة تسوية في الدفاتر.'], ch: 'first-purchase' },
      employees: { title: 'الموظفين', lines: ['اسم الموظف وراتبه ويوم بداية الشغل.', 'السلف بتتسجل من هنا.', 'الراتب بيتصرف من مسير الرواتب.'], ch: 'payroll' },
      users: { title: 'المستخدمين والصلاحيات', lines: ['ضيف كل واحد بيشتغل على التطبيق باسم وكلمة سر.', 'اختار الوظيفة أو ظبط الصلاحيات واحدة واحدة.', 'كل حركة بتتسجل باسم المستخدم اللي عملها.'], ch: 'users' },
      payroll: { title: 'مسير الرواتب', lines: ['راجع الحضور والغياب والسلف لكل موظف.', 'اضغط صرف، والرواتب بتتسجل في الحسابات.', 'الإلغاء بقيد عكسي، والمسير الأصلي بيفضل.'], ch: 'payroll' },
      prices: { title: 'تعديل الأسعار', lines: ['غيّر سعر مجموعة منتجات مرة واحدة.', 'بتختار القسم أو الكل، وبتحدد نسبة أو سعر.', 'التغيير بيتسجل، وتقدر تراجعه في التقارير.'], ch: 'reports' },
      damaged: { title: 'المنتجات التالفة', lines: ['سجّل الكمية اللي باظت وسببها.', 'المخزون بيقل والقيمة بتتسجل كمصروف.', 'مفيش مسح — الحركة بتفضل في الدفتر.'], ch: 'reports' },
      transfer: { title: 'التحويل بين العملاء', lines: ['انقل رصيد من عميل لعميل تاني.', 'بيتسجل قيدين: واحد مدين وواحد دائن.', 'مفيد لو عميل دفع عن عميل.'], ch: 'reports' },
      display: { title: 'شاشة عرض الأسعار', lines: ['شاشة كبيرة للعميل يشوف السعر.', 'بتشتغل على تابلت أو موبايل تاني.', 'مش بتعدّل أي حاجة في الحسابات.'], ch: 'first-sale' },
      pret: { title: 'مرتجع شراء', lines: ['بترجّع بضاعة للمورد.', 'المخزون بيقل والمبلغ بيتخصم من اللي علينا للمورد.', 'بيتسجل بحركة عكسية.'], ch: 'first-purchase' },
      vouchers: { title: 'المقبوضات والمدفوعات', lines: ['مقبوضات لما تاخد فلوس من حد مش عميل فاتورة.', 'سند صرف لما تدفع لحد.', 'السند بيتطبع بالرصيد بعد الحركة.'], ch: 'reports' },
      year: { title: 'أرشيف السنة', lines: ['سنة مقفولة للقراءة فقط.', 'كل تقاريرها وفواتيرها موجودة.', 'مفيش تعديل بعد الإقفال.'], ch: 'year' },
      quotes: { title: 'عروض الأسعار', lines: ['عرض سعر للعميل قبل البيع.', 'مش بيأثر على المخزون ولا الحسابات.', 'لما العميل يوافق، حوّله لفاتورة.'], ch: 'first-sale' },
      customers: { title: 'العملاء', lines: ['كل عميل وتليفونه ورصيده.', 'اضغط عميل عشان تشوف فواتيره ومدفوعاته.', 'التحصيل بيتسجل من شاشة العميل.'], ch: 'reports' },
      customer: { title: 'حساب العميل', lines: ['فواتير العميل ومدفوعاته والرصيد اللي عليه.', 'سجّل تحصيل، أو حوّل رصيد.', 'كل حركة بتبان بالتاريخ.'], ch: 'reports' },
      quote: { title: 'عرض السعر', lines: ['راجع الأصناف والأسعار.', 'اطبعه أو ابعته واتساب.', 'حوّله لفاتورة لما العميل يوافق.'], ch: 'first-sale' }
    }
  };
})();

/* voice.js */
/* Soft Dreams POS — البحث بالصوت (المسار الخفيف)
   التسجيل على الموبايل، والأوديو بس اللي بيطلع لخدمة تحويل الكلام لنص،
   والنص بيرجع، ومطابقة أسماء الأصناف بتحصل على الموبايل.
   كتالوج المتجر ما بيطلعش لأي مكان. مفيش أي خدمة جوجل في المسار ده. */
(function () {
  var MAX_MS = 20000;      /* أقصى مدة تسجيل */
  var TAIL_MS = 1600;      /* يسكت بعد الكلام بمقدار ده فيقف لوحده */
  var UP_MS = 22000;       /* أقصى انتظار للخدمة */
  var MIN_LEVEL = 0.018;   /* مستوى يعتبر كلام */

  var V = {};

  V.canRecord = function () {
    return !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia &&
      (window.AudioContext || window.webkitAudioContext));
  };
  V.online = function () { return navigator.onLine !== false; };

  /* ---------- WAV 16kHz mono 16-bit ---------- */
  function encodeWav(buffers, inRate) {
    var i, len = 0;
    for (i = 0; i < buffers.length; i++) len += buffers[i].length;
    if (!len) return null;
    var all = new Float32Array(len), off = 0;
    for (i = 0; i < buffers.length; i++) { all.set(buffers[i], off); off += buffers[i].length; }
    var outRate = 16000;
    var ratio = inRate / outRate;
    var outLen = Math.floor(all.length / ratio);
    if (outLen < 1) return null;
    var pcm = new Int16Array(outLen);
    for (i = 0; i < outLen; i++) {
      var start = Math.floor(i * ratio), end = Math.min(all.length, Math.floor((i + 1) * ratio));
      var sum = 0, n = 0, k;
      for (k = start; k < end; k++) { sum += all[k]; n++; }
      var s = n ? sum / n : all[Math.min(all.length - 1, start)];
      if (s > 1) s = 1; else if (s < -1) s = -1;
      pcm[i] = s < 0 ? s * 0x8000 : s * 0x7FFF;
    }
    var buf = new ArrayBuffer(44 + pcm.length * 2);
    var dv = new DataView(buf);
    function str(pos, s) { for (var j = 0; j < s.length; j++) dv.setUint8(pos + j, s.charCodeAt(j)); }
    str(0, 'RIFF'); dv.setUint32(4, 36 + pcm.length * 2, true); str(8, 'WAVE');
    str(12, 'fmt '); dv.setUint32(16, 16, true); dv.setUint16(20, 1, true); dv.setUint16(22, 1, true);
    dv.setUint32(24, outRate, true); dv.setUint32(28, outRate * 2, true); dv.setUint16(32, 2, true);
    dv.setUint16(34, 16, true); str(36, 'data'); dv.setUint32(40, pcm.length * 2, true);
    for (i = 0; i < pcm.length; i++) dv.setInt16(44 + i * 2, pcm[i], true);
    return new Blob([buf], { type: 'audio/wav' });
  }

  /* ---------- تسجيل ---------- */
  V.record = function (opt) {
    opt = opt || {};
    return new Promise(function (resolve, reject) {
      var stream = null, ctx = null, proc = null, src = null, stopped = false;
      var buffers = [], total = 0, silence = 0, spoke = false, timer = null, startAt = 0;

      function cleanup() {
        stopped = true;
        if (timer) { clearInterval(timer); timer = null; }
        try { if (proc) { proc.onaudioprocess = null; proc.disconnect(); } } catch (e) { }
        try { if (src) src.disconnect(); } catch (e) { }
        try { if (ctx && ctx.state !== 'closed') ctx.close(); } catch (e) { }
        try { if (stream) stream.getTracks().forEach(function (t) { t.stop(); }); } catch (e) { }
      }
      function finish(why) {
        if (stopped) return;
        cleanup();
        if (!spoke) { reject({ code: 'nospeech' }); return; }
        var blob = encodeWav(buffers, ctx ? ctx.sampleRate : 16000);
        if (!blob || blob.size < 1600) { reject({ code: 'nospeech' }); return; }
        resolve(blob);
      }
      V.stop = function () { finish('manual'); };

      var md = navigator.mediaDevices;
      md.getUserMedia({ audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true, autoGainControl: true } })
        .then(function (st) {
          stream = st;
          if (stopped) { try { st.getTracks().forEach(function (t) { t.stop(); }); } catch (e) { } return; }
          var AC = window.AudioContext || window.webkitAudioContext;
          try { ctx = new AC({ sampleRate: 16000 }); } catch (e) { ctx = new AC(); }
          src = ctx.createMediaStreamSource(st);
          proc = ctx.createScriptProcessor(4096, 1, 1);
          startAt = Date.now();
          proc.onaudioprocess = function (ev) {
            if (stopped) return;
            var data = ev.inputBuffer.getChannelData(0);
            var copy = new Float32Array(data.length);
            copy.set(data);
            buffers.push(copy);
            total += data.length;
            var sum = 0, i;
            for (i = 0; i < data.length; i += 8) sum += data[i] * data[i];
            var rms = Math.sqrt(sum / (data.length / 8));
            if (opt.onLevel) opt.onLevel(Math.min(1, rms * 9));
            var blockMs = (data.length / ctx.sampleRate) * 1000;
            if (rms > MIN_LEVEL) { spoke = true; silence = 0; } else if (spoke) { silence += blockMs; }
            var elapsed = Date.now() - startAt;
            if (opt.onTick) opt.onTick(elapsed, MAX_MS);
            if (silence > TAIL_MS) { finish('silence'); return; }
            if (elapsed > MAX_MS) { finish('max'); return; }
          };
          src.connect(proc);
          proc.connect(ctx.destination);
          if (opt.onStart) opt.onStart(V.stop);
        })
        .catch(function (e) {
          cleanup();
          reject({ code: 'mic', err: e });
        });
    });
  };

  /* ---------- رفع الأوديو واستلام النص ---------- */
  function pickText(body) {
    var j = null;
    try { j = JSON.parse(body); } catch (e) { j = null; }
    if (!j) return { text: String(body || '').trim(), json: null };
    var t = '';
    if (j.result && typeof j.result === 'object') t = j.result.text || (j.result.response && j.result.response.text) || '';
    if (!t) t = j.text || '';
    return { text: String(t || '').trim(), json: j };
  }

  var ERR = {
    bad_key: 'key', busy: 'busy', quota: 'quota', too_big: 'big', too_short: 'nospeech',
    bad_audio: 'fail', ai_failed: 'slow', not_configured: 'unset', forbidden: 'key', not_found: 'unset'
  };

  V.transcribe = function (blob, cfg) {
    cfg = cfg || {};
    var ctl = null, timer = null;
    try { ctl = new AbortController(); } catch (e) { ctl = null; }
    var headers = { 'Content-Type': 'audio/wav' };
    /* مفتاح الجهاز بس: مفيش أي مفتاح حساب على الموبايل */
    if (cfg.key) headers['X-Device-Key'] = cfg.key;
    var opts = { method: 'POST', headers: headers, body: blob };
    if (ctl) opts.signal = ctl.signal;
    var timedOut = false;
    if (ctl) timer = setTimeout(function () { timedOut = true; try { ctl.abort(); } catch (e) { } }, UP_MS);
    return fetch(cfg.url, opts).then(function (r) {
      if (timer) clearTimeout(timer);
      return r.text().then(function (body) {
        var p = pickText(body);
        var code = (p.json && p.json.error) || '';
        if (code) throw { code: ERR[code] || 'fail', status: r.status, svc: code };
        if (!r.ok) throw { code: r.status === 401 || r.status === 403 ? 'key' : 'fail', status: r.status };
        return p.text;
      });
    }).catch(function (e) {
      if (timer) clearTimeout(timer);
      if (timedOut || (e && e.name === 'AbortError')) throw { code: 'timeout' };
      if (e && e.code) throw e;
      throw { code: 'net' };
    });
  };

  /* ---------- اختبار الإعدادات ---------- */
  /* اختبار الإعدادات: /health على الوسيط، من غير ما نرفع صوت */
  V.test = function (cfg) {
    if (!cfg || !cfg.url) return Promise.reject({ code: 'unset' });
    if (!V.online()) return Promise.reject({ code: 'offline' });
    var url = cfg.url.replace(/\/stt\/?$/, '') + '/health';
    var headers = {};
    if (cfg.key) headers['X-Device-Key'] = cfg.key;
    var ctl = null, timer = null;
    try { ctl = new AbortController(); } catch (e) { ctl = null; }
    var opts = { method: 'GET', headers: headers };
    if (ctl) { opts.signal = ctl.signal; timer = setTimeout(function () { try { ctl.abort(); } catch (e) { } }, 12000); }
    return fetch(url, opts).then(function (r) {
      if (timer) clearTimeout(timer);
      return r.text().then(function (b) {
        var j = null;
        try { j = JSON.parse(b); } catch (e) { j = null; }
        if (r.ok && j && j.ok) return { ok: true, label: j.label || '' };
        var code = (j && j.error) || '';
        throw { code: ERR[code] || (r.status === 401 || r.status === 403 ? 'key' : 'fail'), status: r.status };
      });
    }).catch(function (e) {
      if (timer) clearTimeout(timer);
      if (e && e.code) throw e;
      throw { code: 'net' };
    });
  };

  window.VOICE = V;
})();

/* ui.js */
/* Soft Dreams POS — views + bindings */
(function () {
  'use strict';
  var P = window.POS, S = P.S, esc = P.esc, money = P.money, num = P.num;

  var IC = {
    dots: '<svg viewBox="0 0 24 24" fill="currentColor"><circle cx="6" cy="12" r="1.9"/><circle cx="12" cy="12" r="1.9"/><circle cx="18" cy="12" r="1.9"/></svg>',
    close: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>',
    cart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 5h2l2.2 10.2a1.6 1.6 0 0 0 1.6 1.3h7.9a1.6 1.6 0 0 0 1.6-1.2L21 8H6.6"/><circle cx="10" cy="20" r="1.3"/><circle cx="17.5" cy="20" r="1.3"/></svg>',
    box: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4 7v10l8 4 8-4V7z"/><path d="M4 7l8 4 8-4M12 11v10"/></svg>',
    doc: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3.5h7l5 5V20H6z"/><path d="M13 3.5V9h5"/></svg>',
    chart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20V4"/><path d="M4 20h16"/><rect x="7" y="12" width="3" height="5"/><rect x="12" y="8" width="3" height="9"/><rect x="17" y="5" width="3" height="12"/></svg>',
    home: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3.6 10.4 12 3.4l8.4 7"/><path d="M6 9.2V20h12V9.2"/><path d="M10 20v-5.4h4V20"/></svg>',
    more: '<svg viewBox="0 0 24 24" fill="currentColor"><circle cx="6" cy="12" r="1.9"/><circle cx="12" cy="12" r="1.9"/><circle cx="18" cy="12" r="1.9"/></svg>',
    plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
    minus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M5 12h14"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9 7V4.5h6V7M6.5 7l.8 12.5a1.5 1.5 0 0 0 1.5 1.4h6.4a1.5 1.5 0 0 0 1.5-1.4L17.5 7"/></svg>',
    edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20h4l10-10-4-4L4 16z"/><path d="m14.5 5.5 4 4"/></svg>',
    print: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M7 8V3.5h10V8"/><rect x="3.5" y="8" width="17" height="8" rx="2"/><path d="M7 13h10v7.5H7z"/></svg>',
    scan: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8V5.5A1.5 1.5 0 0 1 5.5 4H8M16 4h2.5A1.5 1.5 0 0 1 20 5.5V8M20 16v2.5A1.5 1.5 0 0 1 18.5 20H16M8 20H5.5A1.5 1.5 0 0 1 4 18.5V16"/><path d="M4 12h16"/></svg>',
    help: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.2a2.6 2.6 0 1 1 3.6 2.4c-.8.4-1.1 1-1.1 1.9"/><circle cx="12" cy="17.2" r=".9" fill="currentColor" stroke="none"/></svg>',
    mic: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5.5 11.5a6.5 6.5 0 0 0 13 0M12 18v3M9 21h6"/></svg>',
    back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 5l7 7-7 7"/></svg>',
    wallet: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="6" width="17" height="13" rx="3"/><path d="M3.5 10h17"/><circle cx="17" cy="14.5" r="1.2"/></svg>',
    gear: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3.2"/><path d="M12 3v2.2M12 18.8V21M3 12h2.2M18.8 12H21M5.6 5.6l1.6 1.6M16.8 16.8l1.6 1.6M18.4 5.6l-1.6 1.6M7.2 16.8l-1.6 1.6"/></svg>',
    tag: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M11 3H4v7l9.5 9.5a2 2 0 0 0 2.8 0l3.2-3.2a2 2 0 0 0 0-2.8z"/><circle cx="7.6" cy="7.6" r="1.3"/></svg>',
    info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 11v5.5"/><circle cx="12" cy="8" r=".9" fill="currentColor" stroke="none"/></svg>',
    upload: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4"/><path d="m7.5 8.5 4.5-4.5 4.5 4.5"/><path d="M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15"/></svg>',
    download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v12"/><path d="m7.5 11.5 4.5 4.5 4.5-4.5"/><path d="M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15"/></svg>',
    grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/></svg>',
    users: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="8" r="3.4"/><path d="M3 20v-1.6A5.4 5.4 0 0 1 8.4 13h1.2A5.4 5.4 0 0 1 15 18.4V20"/><path d="M16.5 5.2a3.2 3.2 0 0 1 0 6.1"/><path d="M18 13.2a5 5 0 0 1 3 4.6V20"/></svg>',
    calculator: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="3" width="14" height="18" rx="2.2"/><path d="M8 7h8"/><path d="M8.5 11.5h.01M12 11.5h.01M15.5 11.5h.01M8.5 15h.01M12 15h.01M15.5 15h.01M8.5 18.3h.01M12 18.3h.01M15.5 18.3h.01"/></svg>',
    cloud: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M7 18a4 4 0 0 1-.3-8 5.5 5.5 0 0 1 10.4 1.2A3.4 3.4 0 0 1 17 18z"/></svg>',
    clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/></svg>',
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5.5c0 4.4-2.9 7.7-7 9.5-4.1-1.8-7-5.1-7-9.5V6z"/><path d="m9 12 2 2 4-4"/></svg>',
    pin: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="6" width="16" height="12" rx="2.2"/><path d="M8.5 6v12"/><path d="M12.5 10h4M12.5 13.5h3"/></svg>',
    truck: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h10v9H3z"/><path d="M13 9h4l3 3v3h-7z"/><circle cx="7" cy="18" r="1.6"/><circle cx="17" cy="18" r="1.6"/></svg>',
    ticket: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8a2 2 0 0 0 2-2h12a2 2 0 0 0 2 2v3a2 2 0 0 0 0 4v3a2 2 0 0 0-2 2H6a2 2 0 0 0-2-2v-3a2 2 0 0 0 0-4z"/><path d="M12 7v10" stroke-dasharray="2 2"/></svg>'
  };

  var THEMES = [['navy','كحلي وذهبي',['#0B2038','#C8A24C','#FBF6EC']],['black','أسود وذهبي',['#141414','#C9A227','#FAF6EC']],
    ['green','أخضر غامق',['#0F3B2E','#C9A96A','#F7F4EA']],['burgundy','نبيتي',['#4A1220','#D4AF6A','#FBF3EE']],
    ['silver','فحمي وفضي',['#1F2328','#B9BFC7','#F5F5F2']]];
  var FONTS = [['cairo','Cairo',"'Cairo',sans-serif"],['tajawal','Tajawal',"'Tajawal','Cairo',sans-serif"],['almarai','Almarai',"'Almarai','Cairo',sans-serif"]];
  var UI = window.UI = {};
  var CUR = 'pos';

  /* ---------------- router ---------------- */
  function parse() {
    var h = (location.hash || '#/').replace(/^#\/?/, '').split('/').filter(Boolean);
    if (!h.length) return { name: 'home' };
    if (h[0] === 'help') return { name: 'help', id: h[1], sub: h[2] };
    if (h[0] === 'ledger') return { name: 'ledger', id: h[1] };
    if (h[0] === 'report') return { name: 'report', id: h[1] };
    if (h[0] === 'assistant') return { name: 'assistant' };
    if (h[0] === 'invoice') return { name: 'invoice', id: h[1] };
    if (h[0] === 'preview') return { name: 'preview', id: h[1] };
    if (h[0] === 'income') return { name: 'income' };
    if (h[0] === 'trial') return { name: 'trial' };
    if (h[0] === 'product') return { name: 'product', id: h[1] };
    if (h[0] === 'return') return { name: 'return', id: h[1] };
    if (h[0] === 'ret') return { name: 'ret', id: h[1] };
    if (h[0] === 'reports') return { name: 'reports' };
    if (h[0] === 'brands') return { name: 'brands' };
    if (h[0] === 'backups') return { name: 'backups' };
    if (h[0] === 'opening') return { name: 'opening' };
    if (h[0] === 'update') return { name: 'update' };
    if (h[0] === 'aging') return { name: 'aging' };
    if (h[0] === 'changelog') return { name: 'changelog' };
    if (h[0] === 'import') return { name: 'import' };
    if (h[0] === 'yearclose') return { name: 'yearclose' };
    /* شاشة الوردية/الدرج اتشالت بقرار صاحب المتجر — أي لينك قديم يروح للشاشة الأولى */
    if (h[0] === 'shifts') return { name: 'home' };
    if (h[0] === 'pay') return { name: 'pay' };
    if (h[0] === 'login') return { name: 'login' };
    if (h[0] === 'sync') return { name: 'sync' };
    if (h[0] === 'count') return { name: 'count' };
    if (h[0] === 'employees') return { name: 'employees' };
    if (h[0] === 'users') return { name: 'users' };
    if (h[0] === 'payroll') return { name: 'payroll' };
    if (h[0] === 'prices') return { name: 'prices' };
    if (h[0] === 'damaged') return { name: 'damaged' };
    if (h[0] === 'transfer') return { name: 'transfer' };
    if (h[0] === 'display') return { name: 'display' };
    if (h[0] === 'pret') return { name: 'pret', id: h[1] };
    if (h[0] === 'vouchers') return { name: 'vouchers' };
    if (h[0] === 'year') return { name: 'year', id: h[1], doc: h[2] || '', docId: h[3] || '' };
    if (h[0] === 'quotes') return { name: 'quotes' };
    if (h[0] === 'customers') return { name: 'customers' };
    if (h[0] === 'customer') return { name: 'customer', id: h[1] };
    if (h[0] === 'quote') return { name: 'quote', id: h[1] };
    return { name: h[0] };
  }
  function go(h) { location.hash = h; }
  UI.go = go;

  UI.init = function () {
    var root=document.getElementById('root'), splash=document.getElementById('splash');
    document.getElementById('splashVer').textContent='النسخة '+P.ver.name;
    root.innerHTML='<div class="sect"><div class="card" role="status">بنفتح بيانات المتجر…</div></div>';
    /* شاشة البداية ٥ ثواني ثابتة: البيانات بتتحمل في نفس الوقت، والرئيسية بتظهر بعد الخمسة على طول */
    var SPLASH_MS = 5000, t0 = Date.now();
    var noteErr = function (e) { try { window.__loadErr = String((e && (e.code || e.message)) || e) + ' @' + String(window.__mkLast || '-'); } catch (x) { } };
    var ready = P.loadBook().catch(function (e) { noteErr(e); return new Promise(function (res) { setTimeout(function () { P.loadBook().then(function (v) { res(v); }).catch(function (e2) { noteErr(e2); res(false); }); }, 1500); }); });
    function start() {
      if(splash){splash.classList.add('out');setTimeout(function(){try{splash.remove();}catch(e){}},340);}
      window.addEventListener('hashchange',render);render();
      if(P.ready())setTimeout(function(){P.dailyBackup();},60000);
    }
    /* الشاشة بتقفل أول ما البيانات تبقى جاهزة، و٥ ثواني حد أقصى لو التحميل اتأخر */
    var started = false;
    function startOnce() { if (started) return; started = true; start(); }
    requestAnimationFrame(function(){requestAnimationFrame(function(){
      ready.then(startOnce);
      setTimeout(startOnce, SPLASH_MS);
    });});
  };

  /* نتائج الجسر الأصلي: البلوتوث والـPDF */
  var BT_ERRS = { noperm: 'محتاج إذن البلوتوث', notpaired: 'الطابعة مش متصلة — اقرنها من إعدادات البلوتوث',
    refused: 'الطابعة رفضت الاتصال', offline: 'الطابعة مقفولة أو البطارية فاضية', paper: 'الورق خلص',
    cut: 'الاتصال قطع في نص الطباعة', timeout: 'الطابعة مش بترد' };
  var PDF_ERRS = { noperm: 'محتاج إذن المشاركة', nospace: 'مفيش مساحة على الموبايل',
    noapp: 'واتساب مش متسطب على الجهاز', failed: 'ملف الفاتورة ما اتولدش',
    blank: 'الورقة طلعت فاضية، فمفيش فاتورة اتبعتت. جرّب تاني — ولو اتكرر ابعتلي الأرقام اللي تحت.',
    empty: 'صفحة الفاتورة ما وصلتش للجهاز، فمفيش حاجة اتبعتت. جرّب تاني.',
    narrow: 'مساحة الرسم طلعت صغيرة، فمفيش فاتورة اتبعتت. جرّب تاني.',
    small: 'ملف الفاتورة طلع ناقص، فماتبعتش. جرّب تاني.' };
  window.__btResult = function (res) {
    var s = String(res == null ? 'ok' : res);
    if (s === '' || s === 'ok') { P.toast('الفاتورة اتطبعت على الطابعة'); return true; }
    var code = s.replace(/^err:/, '');
    var msg = BT_ERRS[code] || ('الطباعة وقفت — ' + code);
    P.toast(msg);
    if (code === 'notpaired' || code === 'refused' || code === 'noperm') {
      P.sheet({ title: 'الطابعة', text: msg, options: [
        { label: 'إعدادات الطابعات', fn: function () { go('#/printers'); } },
        { label: 'تمام', fn: function () { } }] });
    }
    return false;
  };
  var pdfStage = '';
  /* 118: ملاحظة من غير ما تلمس مؤقت الـ20 ثانية — بنقول طول النص اللي هنبعته */
  window.__pdfNote = function (s) { pdfStage = String(s == null ? '' : s); return false; };
  window.__pdfResult = function (res) {
    var s = String(res == null ? 'ok' : res);
    /* 116: مراحل الشغل بتيجي بصمت — بنسجلها ونعرضها بس لو حصل فشل */
    if (s.indexOf('err:st:') === 0 || s.indexOf('st:') === 0) {
      pdfStage = s.replace(/^err:/, '');
      try { if (window.__pdfWatch) window.__pdfWatch(); } catch (e) { }
      return false;
    }
    try { if (window.__pdfWatch) window.__pdfWatch(); } catch (e) { }
    var code = s.replace(/^err:/, '');
    /* 117: الكود ok نجاح مهما كان العلم اللي جمبه — مفيش ورقة فشل بعد نجاح */
    if (code === 'ok') {
      pdfStage = '';
      P.toast('الفاتورة راحت على واتساب — دوس إرسال جوه واتساب');
      return true;
    }
    var kind = String(code).split(':')[0];
    try { localStorage.setItem('sd.pdf.last', new Date().toISOString() + ' ' + code + ' @' + pdfStage); } catch (e) { }
    var msg = PDF_ERRS[kind] || PDF_ERRS[code] || ('الإرسال وقف — ' + code);
    if (pdfStage) msg += ' · آخر مرحلة: ' + pdfStage.replace(/^st:/, '');
    if (kind === 'blank' || kind === 'empty' || kind === 'narrow' || kind === 'small') msg += ' · الأرقام: ' + code;
    pdfStage = '';
    var sale = S.ui.openSale || '';
    P.sheet({ title: 'إرسال الفاتورة', text: msg, options: [
      { label: 'جرّب تاني', fn: function () { if (sale) go('#/invoice/' + sale); } },
      { label: 'تمام', fn: function () { if (sale) go('#/invoice/' + sale); } }] });
    return false;
  };
  UI.render = render;
  /* الورديات اتفصلت بقرار صاحب المتجر: مفيش شاشة وردية ومفيش سؤال عنها.
     البيانات القديمة وshiftId على حركات الدفتر زي ما هي، والتجميع اليومي بقى بالتاريخ. */
  var SHIFTS_ON = false;

  function notices() {
    var out = '';
    try {
      var broken = P.broken ? P.broken() : [];
      if (broken.length) {
        out += '<div class="alert bad"><b>البيانات مش مقروءة على الموبايل — التطبيق فاتح للقراءة بس</b>' +
          '<span>مفيش أي حاجة هتتكتب فوق اللي موجود. اعمل نسخة احتياطية أو ارجع لنسخة من الملفات، وبعدها كلّم الدعم.</span></div>';
      }
      if (P.recoverWarn && P.recoverWarn()) out += '<button type="button" class="nb-strip" data-go="#/settings"><span class="nb-dot"></span><b>إصلاح تلقائي للبيانات ما اتنفذش</b><i>بياناتك زي ما هي — كلّم الدعم</i>' + IC.back + '</button>';
      var bs = P.backupState ? P.backupState() : null;
      if (bs && !broken.length) {
        if (!bs.hasPass) out += '<button type="button" class="nb-strip" data-go="#/settings"><span class="nb-dot"></span><b>مفيش نسخة احتياطية بتتعمل</b><i>حدد كلمة السر</i>' + IC.back + '</button>';
        else if (bs.last !== bs.today) out += '<button type="button" class="nb-strip" data-go="#/backups"><span class="nb-dot"></span><b>نسخة النهاردة لسه ما اتعملتش</b><i>اعملها دلوقتي</i>' + IC.back + '</button>';
      }
    } catch (e) { }
    return out;
  }


  /* خانات الأرقام بقت text+inputmode: بنشيل أي حرف مش رقم قبل ما القيمة تتقرا */
  document.addEventListener('input', function (e) {
    var el = e.target;
    if (!el || !el.getAttribute || el.getAttribute('inputmode') !== 'decimal') return;
    var v = String(el.value == null ? '' : el.value);
    var clean = v.replace(/[^\d.\-]/g, '');
    if (clean !== v) el.value = clean;
  }, true);

  /* ستاك الشاشات: بنسجل كل انتقال عشان زرار الرجوع يرجع للشاشة اللي قبلها */
  var NAVSTACK = [], NAVLAST = null;
  function navTrack() {
    var h = location.hash || '#/';
    if (h === NAVLAST) return;
    NAVSTACK.push(h);
    if (NAVSTACK.length > 60) NAVSTACK.shift();
    NAVLAST = h;
  }
  function navPrev() {
    var cur = location.hash || '#/';
    if (NAVSTACK.length && NAVSTACK[NAVSTACK.length - 1] === cur) NAVSTACK.pop();
    return NAVSTACK.length ? NAVSTACK[NAVSTACK.length - 1] : '#/';
  }
  var MAIN_TABS = ['pos', 'stock', 'inventory', 'invoices', 'accounts', 'more'];

  /* ---------- شاشة الخطأ: تشخيص + إعادة بناء أجزاء المنتجات (108) ---------- */
  function pad2(n) { n = Number(n) || 0; return (n < 10 ? '0' : '') + n; }
  function redDiag() {
    var out = [];
    try { out.push('broken=' + ((P.broken && P.broken() || []).join(',') || '-')); } catch (e) { out.push('broken=?'); }
    try { out.push('store=' + String(P.storeProblem && P.storeProblem())); } catch (e) { }
    try { out.push('err=' + String(window.__loadErr || '-')); } catch (e) { }
    try { var M = window.__M || {}, last = '-', tt = -1; for (var k in M) { if (M[k] >= tt) { tt = M[k]; last = k; } } out.push('st=' + last); } catch (e) { }
    try { out.push('rw=' + String(P.recoverWarn && P.recoverWarn() || '-')); } catch (e) { }
    try { out.push('key=' + ((P.encOn && P.encOn()) ? 'ok' : 'none')); } catch (e) { out.push('key=?'); }
    try {
      var n = 0, pfx = '-';
      for (var i = 0; i < localStorage.length; i++) {
        var k = localStorage.key(i);
        if (k && k.indexOf('pos.') === 0) n++;
        if (k === 'pos.products') pfx = String(localStorage.getItem(k) || '').slice(0, 12);
      }
      out.push('keys=' + n); out.push('prod=' + pfx);
    } catch (e) { }
    var el = document.getElementById('sdDiag');
    if (el) el.textContent = out.join(' | ');
    try {
      if (indexedDB.databases) indexedDB.databases().then(function (l) {
        var names = (l || []).map(function (d) { return d.name; });
        var e2 = document.getElementById('sdDiag');
        if (e2) e2.textContent = out.join(' | ') + ' | idb=' + (names.join(',') || '-');
        if (names.indexOf('pos-backups') >= 0) {
          var rq = indexedDB.open('pos-backups');
          rq.onsuccess = function () {
            try {
              var c = rq.result.transaction('b', 'readonly').objectStore('b').count();
              c.onsuccess = function () { var e3 = document.getElementById('sdDiag'); if (e3) e3.textContent += ' | backups=' + c.result; };
            } catch (e) { }
          };
        }
      }).catch(function () { });
    } catch (e) { }
  }
  function redProducts() {
    var box = document.getElementById('sdProd'), acts = document.getElementById('sdActs');
    P.productsPlan().then(function (plan) {
      var L = [];
      if (!plan.meta) L.push('meta: مش مقروء — مش هكتب حاجة.');
      else {
        L.push('meta: n=' + plan.meta.n + ' · len=' + plan.meta.len);
        var got = plan.present.map(function (c) { return c.i + '(' + c.len + ')'; }).join(' ');
        L.push('أجزاء موجودة: ' + (got || 'مفيش'));
        L.push('أجزاء ناقصة: ' + (plan.missing.length ? plan.missing.join(',') : 'مفيش'));
        L.push('المفتاح القديم pos.products: ' + (plan.legacyLen == null ? 'مش موجود' : (plan.legacyLen > 0 ? plan.legacyLen + ' منتج' : '✗')));
        if (plan.overlap) L.push('تقاطع ' + plan.overlap.from + '–' + plan.overlap.to + ': اتقارن ' + plan.overlap.compared + ' · اختلافات ' + plan.overlap.mismatches.length + (plan.overlap.mismatches.length ? (' → ' + plan.overlap.mismatches.join(' ')) : ''));
        if (plan.ok) L.push('الخلاصة: الترتيب متطابق — ينفع أعيد البناء (' + plan.meta.len + ' منتج).');
        else L.push('الخلاصة: مش هكتب حاجة (' + esc(String(plan.why || '?')) + ').');
      }
      if (box) box.innerHTML = L.map(function (x) { return '<div>' + esc(x) + '</div>'; }).join('');
      var canUndo = false;
      try { canUndo = !!localStorage.getItem('pos.products.undo108'); } catch (e) { }
      var html = '';
      if (plan.ok) html += '<button type="button" class="btn" id="sdFix">أعد بناء المنتجات (' + plan.meta.len + ')</button>';
      if (canUndo) html += '<button type="button" class="btn btn-ghost" id="sdUndo" style="margin-top:8px">تراجع عن الإصلاح</button>';
      if (acts) acts.innerHTML = html;
      var f = document.getElementById('sdFix');
      if (f) f.onclick = function () {
        f.disabled = true; f.textContent = 'بيبني…';
        var stEl = document.createElement('div');
        stEl.style.marginTop = '8px'; stEl.textContent = 'الخطوة: نسخة محمية في IndexedDB…';
        if (box) box.appendChild(stEl);
        P.rebuildProducts().then(function (r) {
          if (r && r.ok) {
            stEl.innerHTML = 'تم. المجموع ' + r.total + ' من ' + r.want + '.' +
              '<br>المساحة: قبل ' + P.mb(r.st.usageBefore) + ' · بعد ' + P.mb(r.st.usageAfter) + '.' +
              '<br>كتابة تجربة 130 كيلو: ' + (r.probe && r.probe.ok ? 'نجحت ✔' : ('فشلت (' + esc(String((r.probe && (r.probe.name || r.probe.msg)) || '?')) + ')'));
            f.hidden = true;
            setTimeout(function () { location.reload(); }, 2500);
            return;
          }
          var msg = 'الإصلاح ما تمش (' + esc(String((r && r.code) || '?')) + ')';
          if (r && r.err) msg += ' — ' + esc(String(r.err));
          if (r && r.st && r.st.step) msg += ' · الخطوة: ' + esc(String(r.st.step));
          if (r && r.restored) msg += ' · المفتاح القديم رجع زي ما كان';
          stEl.innerHTML = msg;
          f.disabled = false; f.textContent = 'جرّب تاني';
        }).catch(function (e) {
          stEl.textContent = 'خطأ: ' + String(e && e.message);
          f.disabled = false; f.textContent = 'جرّب تاني';
        });
      };
      var u = document.getElementById('sdUndo');
      if (u) u.onclick = function () {
        var r = P.undoRebuild();
        if (r && r.ok) { P.toast('اتشال الإصلاح — بيفتح من جديد'); setTimeout(function () { location.reload(); }, 900); }
        else P.toast('مفيش حاجة أترجع');
      };
    }).catch(function () { if (box) box.textContent = 'الفحص ما كملش.'; });
  }
  function redBackups() {
    P.toast('بيدوّر على النسخ…');
    P.listBackups().then(function (list) {
      list = (list || []).filter(function (r) { return r && r.data; });
      if (!list.length) { P.toast('مفيش نسخ احتياطية على الموبايل'); return; }
      var rows = list.map(function (r, i) {
        var d = new Date(num(r.at) || 0);
        var when = d.getDate() + '/' + (d.getMonth() + 1) + '/' + d.getFullYear() + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
        return '<div style="display:flex;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid rgba(0,0,0,.08);font-size:12px">' +
          '<span><b>[' + i + ']</b> ' + esc(when) + '</span><span>' + Math.round((num(r.size) || 0) / 1024) + 'KB · ' + esc(String(r.tag || '-')) + '</span></div>';
      }).join('');
      P.sheet({ title: 'النسخ على الموبايل (' + list.length + ')', html: '<div style="max-height:44vh;overflow:auto;text-align:right">' + rows + '</div>', options: [{ label: 'تمام', fn: function () { } }] });
    }).catch(function () { P.toast('مش قادر أقرا النسخ'); });
  }

  /* التاريخ والساعة في الشاشة الأولى: بيتحدثوا لوحدهم، وبيتصححوا أول ما
     التطبيق يرجع من الخلفية أو تتغير الساعة، من غير أي تحميل على الشاشة. */
  var AR_MONTHS = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];
  var AR_DAYS = ['الأحد', 'الاثنين', 'الثلاثاء', 'الأربعاء', 'الخميس', 'الجمعة', 'السبت'];
  /* التقويم الهجري: بنستخدم حساب التقويم اللي جوه الموبايل نفسه (أم القرى)،
     فاليوم بيتغير بالظبط لما تاريخ الموبايل يتغير — من غير أي قاعدة من عندنا. */
  var HIJRI_FMT = null;
  try {
    HIJRI_FMT = new Intl.DateTimeFormat('ar-SA-u-ca-islamic-umalqura-nu-latn', { day: 'numeric', month: 'long', year: 'numeric' });
    HIJRI_FMT.format(new Date());
  } catch (e) { HIJRI_FMT = null; }
  function hijriText(d) {
    if (!HIJRI_FMT) return '';
    var t = '';
    try { t = HIJRI_FMT.format(d); } catch (e) { return ''; }
    return String(t).replace(/\s*هـ\s*$/, '').replace(/\s+/g, ' ').trim();
  }
  function nowStamp() {
    var d = new Date();
    var h = d.getHours(), m = d.getMinutes();
    var h12 = h % 12; if (!h12) h12 = 12;
    return {
      date: AR_DAYS[d.getDay()] + ' ' + d.getDate() + ' ' + AR_MONTHS[d.getMonth()] + ' ' + d.getFullYear(),
      hijri: hijriText(d),
      time: h12 + ':' + (m < 10 ? '0' + m : m) + ' ' + (h < 12 ? 'ص' : 'م')
    };
  }
  function nowPaint() {
    var a = document.getElementById('qNowDate'), h = document.getElementById('qNowHijri'), b = document.getElementById('qNowTime');
    if (!a && !b && !h) return;
    var s = nowStamp();
    if (a && a.textContent !== s.date) a.textContent = s.date;
    if (h && h.textContent !== s.hijri) h.textContent = s.hijri;
    if (b && b.textContent !== s.time) b.textContent = s.time;
  }
  function nowStart() {
    if (window.__nowTimer) { nowPaint(); return; }
    window.__nowTimer = setInterval(nowPaint, 5000);
    document.addEventListener('visibilitychange', function () { if (!document.hidden) nowPaint(); });
    window.addEventListener('pageshow', nowPaint);
    window.addEventListener('focus', nowPaint);
    nowPaint();
  }

  function render() {
    nowStart();
    navTrack();
    var r=parse(),root=document.getElementById('root'),html='',form=root.querySelector('.pos-product-form'),kept=null;
    if(form&&r.name==='product'&&form.getAttribute('data-form-key')===(r.id||'new')){kept={};PRODUCT_FORM_IDS.forEach(function(id){var e=document.getElementById(id);if(e)kept[id]=e.value;});kept.open=!!form.querySelector('details[open]');}
    if(r.name!=='product'&&CUR==='product')S.ui.newPhoto=null;
    CUR = r.name;
    root.classList.toggle('no-nav',false);
    if (!P.ready()) {
      root.innerHTML='<div class="alert bad"><b>بيانات المتجر مش مقروءة. الحفظ متوقف.</b>' +
        '<span>التطبيق ما غيّرش البيانات الموجودة. ما تمسحش بيانات التطبيق، وخلّي النسخة الاحتياطية معاك.</span>' +
        '<span id="sdDiag" dir="ltr" style="display:block;margin-top:8px;font-family:monospace;font-size:11px;line-height:1.6;opacity:.85">…</span>' +
        '<div id="sdProd" style="margin-top:10px;font-size:12px;line-height:1.9">بيفحص المنتجات…</div>' +
        '<div id="sdActs" style="margin-top:10px"></div>' +
        '<button type="button" class="btn" id="sdRecBtn" style="margin-top:10px">النسخ الاحتياطية على الموبايل</button>' +
        '<span style="display:block;margin-top:6px;font-size:11px;opacity:.75">النسخ مش بتتفتح من غير كلمة سرها.</span></div>';
      document.getElementById('tabbar').hidden=true;
      redDiag();
      var rb = document.getElementById('sdRecBtn');
      if (rb) rb.onclick = redBackups;
      redProducts();
      return;
    }
    if(!P.unlocked()) {root.innerHTML='<div class="sect"><div class="card"><b>البرنامج مقفول</b><p>'+(P.hasPin&&P.hasPin()?'ادخل برقم المالك من غير نت، أو بحساب المدير بالنت.':'ادخل بحساب الموظف، أو بإيميل وكلمة سر الإدارة لو دي أول مرة.')+'</p></div></div>'+viewLogin(true);document.getElementById('tabbar').hidden=true;bind({name:'lock'});return;}
    if (r.name === 'home') html = viewHome();
    else if (r.name === 'suppliers') html = viewSuppliers();
    else if (r.name === 'returns') html = viewReturnsHub();
    else if (r.name === 'messages') html = viewMessages();
    else if (r.name === 'pos') html = viewPOS();
    else if(r.name==='inventory')html=viewInventory();
    else if(r.name==='categorynew')html=viewCategoryNew();
    else if (r.name === 'stock') html = viewStock();
    else if (r.name === 'invoices') html = viewInvoices();
    else if (r.name === 'accounts') html = viewAccounts();
    else if (r.name === 'more') html = viewMore();
    else if (r.name === 'buy') html = viewBuy();
    else if (r.name === 'expenses') html = viewExpenses();
    else if (r.name === 'settings') html = viewSettings();
    else if (r.name === 'printers') html = viewPrinters();
    else if (r.name === 'product') html = viewProductForm(r.id);
    else if (r.name === 'help') html = viewHelp(r.id, r.sub);
    else if (r.name === 'ledger') html = P.can('reports')?viewStatements(r.id):lockCard('دفتر الحسابات محتاج صلاحية التقارير.');
    else if (r.name === 'report') html = P.can('reports')?viewReport(r.id):lockCard('التقارير بتحتاج صلاحية.');
    else if (r.name === 'assistant') html = viewAssistant();
    else if (r.name === 'invoice') html = viewInvoice(r.id);
    else if (r.name === 'return') html = viewReturn(r.id);
    else if (r.name === 'ret') html = viewReturnDoc(r.id);
    else if (r.name === 'audit') html = P.can('reports') ? viewAudit() : lockCard('التدقيق محتاج صلاحية التقارير.');
    else if (r.name === 'maint') html = P.can('reports') ? viewMaint() : lockCard('الصيانة محتاجة صلاحية التقارير.');
    else if (r.name === 'reports') html = viewReports();
    else if (r.name === 'backups') html = viewBackups();
    else if (r.name === 'opening') html = viewOpening();
    else if (r.name === 'update') html = viewUpdate();
    else if (r.name === 'aging') html = viewAging();
    else if (r.name === 'changelog') html = viewChangeLog();
    else if (r.name === 'import') html = viewImport();
    else if (r.name === 'clearproducts') html = viewClearProducts();
    else if (r.name === 'calc') html = viewCalc();
    else if (r.name === 'scan') html = viewScan();
    else if (r.name === 'yearclose') html = viewYearClose();
    else if (r.name === 'pay') html = viewPay();
    else if (r.name === 'login') html = viewLogin();
    else if (r.name === 'sync') html = viewSync();
    else if (r.name === 'count') html = viewCount();
    else if (r.name === 'employees') html = viewEmployees();
    else if (r.name === 'users') html = viewUsers();
    else if (r.name === 'payroll') html = viewPayroll();
    else if (r.name === 'brands') html = viewBrands();
    else if (r.name === 'prices') html = viewPrices();
    else if (r.name === 'damaged') html = viewDamaged();
    else if (r.name === 'transfer') html = viewTransfer();
    else if (r.name === 'display') html = viewDisplay();
    else if (r.name === 'pret') html = viewPurchaseReturn(r.id);
    else if (r.name === 'vouchers') html = viewVouchers();
    else if (r.name === 'year') html = viewYear(r.id, r.doc, r.docId);
    else if (r.name === 'quotes') html = viewQuotes();
    else if (r.name === 'customers') html = viewCustomers();
    else if (r.name === 'customer') html = viewCustomer(r.id);
    else if (r.name === 'quote') html = viewQuote(r.id);
    else if (r.name === 'preview') html = viewPreview(r.id);
    else if (r.name === 'income') html = viewStatements('income', true);
    else if (r.name === 'trial') html = viewStatements('trial', true);
    else html = viewPOS();
    var routeKey = r.name + '|' + (r.id || '') + '|' + (r.cat || '');
    var firstPaint = render.__lastRoute !== routeKey;
    render.__lastRoute = routeKey;
    root.innerHTML = (r.name==='home'||r.name==='reports'||r.name==='invoice'||r.name==='pos'||r.name==='inventory'||r.name==='messages'||r.name==='product'?'':notices()) + '<div class="' + (firstPaint ? 'fade' : '') + '">' + html + '</div>';
    document.body.classList.toggle('on-sale', r.name === 'pos');
    var barEl = root.querySelector('.sale-totalbar');
    document.documentElement.style.setProperty('--barh', (barEl ? barEl.offsetHeight : 61) + 'px');
    var hideNav = ['inventory','categorynew','messages','suppliers','returns','help', 'ledger', 'report', 'assistant', 'invoice', 'product', 'return', 'quote', 'customer', 'year', 'pay', 'vouchers', 'login', 'sync', 'count', 'prices', 'damaged', 'transfer', 'display', 'pret', 'employees', 'payroll', 'users', 'brands', 'audit', 'maint'].indexOf(r.name) >= 0;
    document.getElementById('tabbar').hidden = hideNav;
    if (!hideNav) tabbar(r);
    if(kept){PRODUCT_FORM_IDS.forEach(function(id){var e=document.getElementById(id);if(e&&Object.prototype.hasOwnProperty.call(kept,id))e.value=kept[id];});var extra=root.querySelector('.pos-product-extra');if(extra)extra.open=kept.open;}
    try { bind(r); }
    catch (e) {
      try { var d0=document.getElementById('errlog'); if(d0){d0.textContent='⚠ '+(e&&(e.message||e)||'خطأ'); d0.style.display='block';} } catch(x){}
      try { bindSafe(r); } catch (e2) {}
    }
    if(!kept)window.scrollTo(0,0);
    if(r.name==='stock' && S.ui.focusStock){S.ui.focusStock=false;var input=document.getElementById('sq');if(input)input.focus();}
  }

  function tabbar(r) {
    var cartN = S.ui.cart.length;
    var tabs = [
      { k: 'home', label: 'الرئيسية', icon: IC.home, href: '#/', on: r.name === 'home' },
      { k: 'pos', label: 'البيع', icon: IC.cart, href: '#/pos', on: r.name === 'pos', cnt: cartN },
      { k: 'stock', label: 'المخزون', icon: IC.box, href:'#/inventory',on:r.name==='stock'||r.name==='inventory' },
      { k: 'invoices', label: 'الفواتير', icon: IC.doc, href: '#/invoices', on: r.name === 'invoices' },
      { k: 'accounts', label: 'الحسابات', icon: IC.chart, href: '#/accounts', on: r.name === 'accounts' },
      { k: 'more', label: 'المزيد', icon: IC.more, href: '#/more', on: ['more', 'buy', 'expenses', 'settings', 'printers'].indexOf(r.name) >= 0 }
    ];
    document.getElementById('tabbar').innerHTML = tabs.map(function (t) {
      return '<button data-go="' + t.href + '" class="' + (t.on ? 'on' : '') + '">' + t.icon +
        (t.cnt ? '<span class="cnt">' + t.cnt + '</span>' : '') + '<span>' + t.label + '</span></button>';
    }).join('');
  }

  function topbar() {
    var s = S.settings;
    return '<div class="topbar"><div class="row"><button class="mini" data-go="#/" aria-label="الشاشة الرئيسية">'+HOME_ICONS.menu+'</button><img src="logo-256.webp" alt="">' +
      '<div style="flex:1"><b>' + esc(s.shopName || 'سوفت دريمز') + '</b><span>حسابات المتجر</span></div>' +
      '<button class="helpbtn" data-go="#/help/' + esc(CUR) + '" aria-label="تعليمات الشاشة">' + IC.help + '</button>' +
      '<div style="font-size:11px;font-weight:800;color:var(--gold-deep)">' + P.fmtDate(P.todayISO()) + '</div></div></div>';
  }
  function head(title, sub, noHelp) {
    return '<div class="admin-hdr"><div class="row" style="display:flex;align-items:center;gap:10px">' +
      '<button class="mini" style="background:rgba(255,255,255,.12);color:#F6EEDD" data-back="1">' + IC.back + '</button>' +
      '<div style="flex:1"><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) + '</div></div>' +
      (noHelp ? '' : '<button class="helpbtn" data-go="#/help/' + esc(CUR) + '" aria-label="تعليمات الشاشة">' + IC.help + '</button>') + '</div></div>';
  }
  /* هيدر فاتح: نفس هيدر الشاشات بس بخلفية بيضا وكحلي على فاتح */
  function headLight(title, sub, noHelp) {
    return '<div class="admin-hdr light"><div class="row" style="display:flex;align-items:center;gap:10px">' +
      '<button class="mini" data-back="1">' + IC.back + '</button>' +
      '<div style="flex:1"><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) + '</div></div>' +
      (noHelp ? '' : '<button class="helpbtn" data-go="#/help/' + esc(CUR) + '" aria-label="تعليمات الشاشة">' + IC.help + '</button>') + '</div></div>';
  }
  function sectHead(t, right) {
    return '<div class="sect-head"><h2><i></i>' + esc(t) + '</h2>' + (right || '') + '</div>';
  }


  /* ---------------- help / manual ---------------- */
  function viewHelp(id, sub) {
    var M = window.MANUAL || { chapters: [], screens: {} };
    var html = '';
    if (id === 'ch' && sub) {
      var ch = (M.chapters || []).filter(function (c) { return c.id === sub; })[0];
      if (ch) {
        html = head(ch.title, 'الدليل', 1);
        html += '<div class="sect"><div class="card"><p style="margin:0 0 10px;font-size:13px;line-height:1.9">' + esc(ch.what) + '</p>' +
          '<ol style="margin:0;padding-inline-start:18px;font-size:13px;line-height:2">' +
          ch.steps.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ol>' +
          (ch.note ? '<div class="note" style="margin-top:12px">' + esc(ch.note) + '</div>' : '') + '</div></div>';
        html += '<div class="sect"><button class="btn btn-ghost btn-block" data-go="#/help">رجوع لكل الفصول</button></div>';
        return html;
      }
    }
    if (id && id !== 'ch' && M.screens && M.screens[id]) {
      var sc = M.screens[id];
      html = head(sc.title, 'تعليمات الشاشة', 1);
      html += '<div class="sect"><div class="card"><ul style="margin:0;padding-inline-start:18px;font-size:13px;line-height:2">' +
        sc.lines.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul></div></div>';
      html += '<div class="sect" style="display:flex;flex-direction:column;gap:8px">' +
        (sc.ch ? '<button class="btn btn-gold btn-block" data-go="#/help/ch/' + esc(sc.ch) + '">الفصل الكامل: ' + esc(((M.chapters || []).filter(function (c) { return c.id === sc.ch; })[0] || {}).title || '') + '</button>' : '') +
        '<button class="btn btn-ghost btn-block" data-go="#/help">كل فصول الدليل</button></div>';
      return html;
    }
    html = head('الدليل والتعليمات', 'كل شاشة بالعربي', 1);
    html += '<div class="sect"><div class="card"><b style="font-size:13px">' + esc(M.title || '') + '</b>' +
      '<p style="margin:6px 0 0;font-size:12px;line-height:1.8;color:var(--muted)">' + esc(M.sub || '') + '</p></div></div>';
    html += '<div class="sect"><div class="card" style="padding:6px 14px">' +
      (M.chapters || []).map(function (c, i) {
        return '<div class="mrow" data-go="#/help/ch/' + esc(c.id) + '" style="display:flex;align-items:center;gap:10px;padding:13px 0;' +
          (i < M.chapters.length - 1 ? 'border-bottom:1px solid var(--line);' : '') + 'font-weight:700">' +
          '<span style="width:22px;height:22px;border-radius:7px;background:var(--cream-2);color:var(--gold-deep);display:grid;place-items:center;font-size:11px">' + (i + 1) + '</span>' +
          '<span>' + esc(c.title) + '</span></div>';
      }).join('') + '</div></div>';
    html += '<div class="foot">لو الشاشة اللي قدامك مش واضحة، اضغط علامة الاستفهام اللي فوق</div>';
    return html;
  }

  /* ---------------- voice + barcode ---------------- */
  var sayTarget = 'q', scanTarget = 'q';

  function applySaid(t, txt) {
    txt = String(txt || '').trim();
    if (!txt) return;
    if (t === 'sq') { S.ui.sq = txt; render(); return; }
    var q = txt.toLowerCase();
    var hits = S.products.filter(function (p) {
      return (p.name + ' ' + (p.barcode || '') + ' ' + (p.model || '')).toLowerCase().indexOf(q) >= 0;
    });
    var norm = function (x) { return String(x || '').replace(/\s+/g, ' ').trim(); };
    if (hits.length === 1 && norm(hits[0].name) === norm(txt)) { S.ui.q = ''; addToCart(hits[0].id); P.toast('اتضاف: ' + hits[0].name); return; }
    S.ui.q = txt; render();
    if (!hits.length) P.toast('مفيش منتج بالاسم ده — جرّب تقول جزء من الاسم');
    else P.toast(hits.length + ' نتيجة — اختار المنتج');
  }

  /* كود الفاتورة: السنة|رقم الفاتورة — يفتح الفاتورة نفسها من أي شاشة */
  function openInvoiceCode(code) {
    var m = /^(\d{4})\|(.+)$/.exec(String(code || '').trim());
    if (!m) return false;
    var year = m[1], no = m[2].trim(), s = null, i;
    var cur = P.S.sales || [];
    for (i = 0; i < cur.length; i++) if (String(cur[i].no) === no && String(cur[i].date || '').slice(0, 4) === year) { s = cur[i]; break; }
    if (!s) {
      var a = (P.S.archives || {})[year];
      var list = a && a.sales ? a.sales : [];
      for (i = 0; i < list.length; i++) if (String(list[i].no) === no) { s = list[i]; break; }
    }
    if (!s) { P.toast('مفيش فاتورة رقم ' + no + ' في سنة ' + year); return true; }
    P.toast('فاتورة رقم ' + no + ' — ' + year);
    go('#/invoice/' + s.id);
    return true;
  }
  function applyCode(t, code) {
    code = String(code || '').trim();
    if (!code) return;
    if(t==='pBarcode'){var el=document.getElementById('pBarcode');if(el&&parse().name==='product'&&P.can('editProduct')){el.value=code;el.dispatchEvent(new Event('input',{bubbles:true}));P.toast('اتقرا الباركود');}return;}
    if (t === 'sq') { S.ui.sq = code; render(); return; }
    var p = P.productByCode(code);
    if (p) { S.ui.q = ''; addToCart(p.id); return; }
    S.ui.q = code; render();
    P.toast('مفيش منتج بالباركود ' + code + ' — ضيفه من المخزون');
  }

  /* ---------------- البحث بالصوت: أوديو لفوق، نص لتحت، ومطابقة على الموبايل ---------------- */
  var vTimer = null;

  function sttCfg() {
    var s = S.settings || {};
    return { url: String(s.sttUrl || '').trim(), key: String(s.sttToken || '').trim() };
  }

  function vSheet(html) {
    var el = document.getElementById('sheet');
    if (!el) return;
    el.innerHTML = '<div class="sheet">' + html + '</div>';
    el.hidden = false;
  }

  function vClose() {
    var el = document.getElementById('sheet');
    if (el) { el.hidden = true; el.innerHTML = ''; }
    if (vTimer) { clearInterval(vTimer); vTimer = null; }
  }

  function focusSearch() {
    setTimeout(function () {
      var i = document.getElementById(sayTarget === 'sq' ? 'sq' : 'q');
      if (i) { i.focus(); i.scrollIntoView({ block: 'center' }); }
    }, 80);
  }

  function voiceNotice(kind, extra) {
    var title = '', text = '', opts = [];
    if (kind === 'unset') {
      title = 'البحث بالصوت لسه مش متظبط';
      text = 'التطبيق محتاج خدمة بتحول الكلام لنص. افتح الإعدادات وحط رابط الخدمة ومفتاحها، وبعد كده الميكروفون هيشتغل. الكتابة ومسح الباركود شغالين عادي.';
      opts = [{ label: 'افتح الإعدادات', fn: function () { go('#/settings'); } }, { label: 'هكتب اسم الصنف', fn: focusSearch }];
    } else if (kind === 'offline') {
      title = 'الصوت محتاج إنترنت دلوقتي';
      text = 'مفيش اتصال بالنت في اللحظة دي. البحث بالصوت بيحتاج نت، إنما الكتابة ومسح الباركود شغالين من غير نت.';
      opts = [{ label: 'هكتب اسم الصنف', fn: focusSearch }, { label: 'هعمل مسح باركود', fn: function () { startScan(sayTarget); } }];
    } else if (kind === 'mic') {
      title = 'الميكروفون مقفول';
      text = 'التطبيق مش مسموح له يستخدم الميكروفون. افتح إذن الميكروفون من إعدادات الموبايل، أو اكتب اسم الصنف دلوقتي.';
      opts = [{ label: 'افتح إعدادات التطبيق', fn: function () { if (window.Android && window.Android.openAppSettings) window.Android.openAppSettings(); else P.toast('افتح إعدادات الموبايل > التطبيقات'); } }, { label: 'هكتب اسم الصنف', fn: focusSearch }];
    } else if (kind === 'nospeech') {
      title = 'مسمعتش حاجة';
      text = 'مجاش صوت واضح. جرّب تاني وقول اسم الصنف في هدوء، أو اكتبه.';
      opts = [{ label: 'جرّب تاني', fn: voiceStart }, { label: 'هكتب اسم الصنف', fn: focusSearch }];
    } else if (kind === 'key') {
      title = 'مفتاح الخدمة مش مظبوط';
      text = 'الخدمة رفضت المفتاح اللي في الإعدادات. راجع المفتاح أو الرابط، أو اكتب اسم الصنف دلوقتي.';
      opts = [{ label: 'افتح الإعدادات', fn: function () { go('#/settings'); } }, { label: 'هكتب اسم الصنف', fn: focusSearch }];
    } else if (kind === 'busy') {
      title = 'الخدمة مشغولة دلوقتي';
      text = 'في طلبات صوت كتير في اللحظة دي. استنى شوية وجرّب تاني، أو اكتب اسم الصنف أو امسح الباركود.';
      opts = [{ label: 'جرّب تاني', fn: voiceStart }, { label: 'هكتب اسم الصنف', fn: focusSearch }];
    } else if (kind === 'quota') {
      title = 'حد الصوت اليومي خلص';
      text = 'وصلنا لحد الصوت المسموح لليوم على الجهاز ده. الكتابة ومسح الباركود شغالين عادي، والصوت هيرجع بكرة.';
      opts = [{ label: 'هكتب اسم الصنف', fn: focusSearch }];
    } else if (kind === 'big') {
      title = 'التسجيل طويل';
      text = 'الكلام كان طويل أكتر من اللازم. قول اسم الصنف في ثانية أو اتنين، أو اكتبه.';
      opts = [{ label: 'جرّب تاني', fn: voiceStart }, { label: 'هكتب اسم الصنف', fn: focusSearch }];
    } else if (kind === 'slow') {
      title = 'الخدمة مش بترد دلوقتي';
      text = 'الخدمة اللي بتحول الكلام لنص ماردتش في الوقت. جرّب تاني بعد شوية، أو اكتب اسم الصنف أو امسح الباركود.';
      opts = [{ label: 'جرّب تاني', fn: voiceStart }, { label: 'هكتب اسم الصنف', fn: focusSearch }];
    } else {
      title = 'الصوت مظبطش دلوقتي';
      text = 'حصلت مشكلة في تحويل الكلام لنص. الكتابة ومسح الباركود شغالين عادي.';
      opts = [{ label: 'جرّب تاني', fn: voiceStart }, { label: 'هكتب اسم الصنف', fn: focusSearch }];
    }
    if (extra) text = extra + ' ' + text;
    vSheet('<h3>' + esc(title) + '</h3><p>' + esc(text) + '</p>' +
      opts.map(function (x, i) { return '<button class="opt" data-vi="' + i + '">' + esc(x.label) + '</button>'; }).join('') +
      '<button class="btn btn-ghost btn-block" data-vi="x">إلغاء</button>');
    var el = document.getElementById('sheet');
    el.querySelectorAll('[data-vi]').forEach(function (b) {
      b.addEventListener('click', function () {
        var k = b.getAttribute('data-vi');
        vClose();
        if (k === 'x') return;
        var x = opts[Number(k)];
        if (x && x.fn) x.fn();
      });
    });
  }

  function applyVoiceText(t, txt) {
    txt = String(txt || '').replace(/\s+/g, ' ').trim();
    if (!txt) { voiceNotice('nospeech'); return; }
    if (t === 'sq') { S.ui.sq = txt; render(); P.toast('سمعت: ' + txt); return; }
    var exact = S.products.filter(function (p) { return String(p.name || '').replace(/\s+/g, ' ').trim() === txt; });
    if (exact.length === 1) { S.ui.q = ''; addToCart(exact[0].id); P.toast('اتضاف: ' + exact[0].name); return; }
    S.ui.q = txt; render();
    /* نفس فلترة شاشة البيع: لو فيه نتايج بالاسم، الكارت اللي تحت هو اللي بيظهر */
    var qq = txt.toLowerCase();
    var shown = S.products.filter(function (p) {
      return (p.name + ' ' + (p.barcode || '') + ' ' + (p.model || '')).toLowerCase().indexOf(qq) >= 0;
    }).length;
    if (shown) { P.toast('سمعت: ' + txt + ' — ' + shown + ' نتيجة'); return; }
    var near = P.fuzzyProducts(txt, 5);
    P.toast(near.length ? ('سمعت: ' + txt + ' — أقرب ' + near.length + ' أصناف تحت') : ('سمعت: ' + txt + ' — مفيش صنف قريب، جرّب تقول جزء من الاسم'));
  }

  function voiceUpload(blob, cfg) {
    vSheet('<h3>بجيب النص…</h3><p>ثواني.</p>' +
      '<div class="vbar vbar-wait"><i></i></div>' +
      '<button class="btn btn-ghost btn-block" id="vCancel">إلغاء</button>');
    var c = document.getElementById('vCancel');
    if (c) c.addEventListener('click', vClose);
    window.VOICE.transcribe(blob, cfg).then(function (text) {
      vClose();
      if (!String(text || '').trim()) { voiceNotice('nospeech'); return; }
      applyVoiceText(sayTarget, text);
    }).catch(function (e) {
      vClose();
      var code = e && e.code;
      if (code === 'timeout' || code === 'net') { voiceNotice(VOICE.online() ? 'slow' : 'offline'); return; }
      if (code === 'key' || code === 'busy' || code === 'quota' || code === 'big' || code === 'slow' || code === 'unset') { voiceNotice(code); return; }
      voiceNotice('fail');
    });
  }

  function voiceStart() {
    if (!window.VOICE || !VOICE.canRecord()) { P.toast('الصوت مش متاح على الجهاز ده — اكتب اسم الصنف أو امسح الباركود'); return; }
    var cfg = sttCfg();
    if (!cfg.url) { voiceNotice('unset'); return; }
    if (!VOICE.online()) { voiceNotice('offline'); return; }
    vSheet('<h3>اتكلم دلوقتي</h3><p>قول اسم الصنف — زي: فوطه الحسن والحسين</p>' +
      '<div class="vbar"><i id="vLevel"></i></div>' +
      '<div class="vhint2" id="vTime">بيسمع…</div>' +
      '<button class="btn btn-gold btn-block" id="vStop">خلصت الكلام</button>' +
      '<button class="btn btn-ghost btn-block" id="vCancel">إلغاء</button>');
    var st = document.getElementById('vStop');
    if (st) st.addEventListener('click', function () { if (window.VOICE && VOICE.stop) VOICE.stop(); });
    var cn = document.getElementById('vCancel');
    if (cn) cn.addEventListener('click', function () { if (window.VOICE && VOICE.stop) { try { VOICE.stop(); } catch (e) { } } vClose(); });
    VOICE.record({
      onLevel: function (v) { var b = document.getElementById('vLevel'); if (b) b.style.width = Math.max(3, Math.round(v * 100)) + '%'; },
      onTick: function (ms) { var t = document.getElementById('vTime'); if (t) t.textContent = 'بيسمع… ' + Math.round(ms / 1000) + ' ث'; }
    }).then(function (blob) {
      voiceUpload(blob, cfg);
    }).catch(function (e) {
      vClose();
      if (e && e.code === 'nospeech') { voiceNotice('nospeech'); return; }
      voiceNotice('mic');
    });
  }

  function startVoice(t) {
    sayTarget = t || 'q';
    voiceStart();
  }

  var scanPhotoOnly = false, scanRoute='';

  function startScan(t) {
    scanTarget=t||'q';scanRoute=location.hash;
    if (!(window.Android && window.Android.scanBarcode)) { P.toast('كاميرا الباركود بتشتغل جوه التطبيق على الموبايل'); return; }
    if (scanPhotoOnly && window.Android.scanBarcodePhoto) { window.Android.scanBarcodePhoto(); return; }
    window.Android.scanBarcode();
  }

  /* أزرار الصيانة: مربوطة على مستوى الصفحة عشان تشتغل من أي حالة رسم */
  document.addEventListener('click', function (e) {
    var t = e.target;
    var fx = t && t.closest ? t.closest('[data-fix]') : null;
    if (fx) { e.preventDefault(); openFixSheet([fx.getAttribute('data-fix')]); return; }
    var mb = t && t.closest ? t.closest('[data-more]') : null;
    if (mb) { e.preventDefault(); var mk = mb.getAttribute('data-more');
      var shownNow = num(mb.getAttribute('data-shown')) || 0;
      var keepY = window.scrollY || window.pageYOffset || 0;
      S.ui['pg' + mk] = shownNow + Number(mb.getAttribute('data-per') || 40); render();
      window.scrollTo(0, keepY); return; }
    var ck = t && t.closest ? t.closest('[data-cmpkind]') : null;
    if (ck) { e.preventDefault(); S.ui.cmpKind = ck.getAttribute('data-cmpkind'); render(); return; }
    var sl = t && t.closest ? t.closest('[data-slowdays]') : null;
    if (sl) { e.preventDefault(); S.ui.slowDays = Number(sl.getAttribute('data-slowdays')) || 90; render(); return; }
    var all = t && t.closest ? t.closest('#auFixAll') : null;
    if (all) { e.preventDefault(); openFixSheet(null); }
  });

  window.__onSpeech = function (txt) { applySaid(sayTarget, txt); };
  window.__onSpeechError = function (m) { P.toast(m || 'مسمعتش حاجة — جرّب تاني'); };
  window.__onBarcode=function(code){if(openInvoiceCode(code))return;if(scanRoute!==location.hash)return;applyCode(scanTarget,code);};
  window.__onBarcodeCancel=function(){if(scanRoute!==location.hash)return;P.toast('القراءة اتلغت. اكتب الباركود أو جرّب تاني.');var f=document.getElementById(scanTarget);if(f)f.focus();};
  /* Google's scanner is not on this phone: photograph the barcode from now on */
  window.__onScanPhoto = function () {
    P.toast('هصوّر الباركود — خلي الباركود في نص الصورة');
  };
  window.__onBarcodeError=function(m){if(scanRoute!==location.hash)return;P.toast(m||'الباركود ما اتقراش. اكتب الرقم أو جرّب تاني.');var field=document.getElementById(scanTarget);if(field)field.focus();};
  window.__onBtOk=function(){P.toast('المستند اتبعت للطابعة. راجع الورقة.');};
  window.__onSystemPrintError=function(m){P.toast(m||'طباعة أندرويد مش متاحة. المستند محفوظ.');};
  window.__onBtPrint=function(m){
    var area=document.getElementById('printArea'), options=[];
    if(area&&area.innerHTML)options.push({label:'طباعة أندرويد بدل البلوتوث',fn:function(){P.systemPrint();}});
    if(P.can('printers'))options.push({label:'إعدادات الطابعات',fn:function(){go('#/printers');}});
    P.sheet({title:'الطباعة ما كملتش',text:(m||'الطابعة مش متوصلة.')+' مفيش تغيير في الدفاتر. راجع الورقة قبل ما تطبع تاني.',options:options});
  };
  window.__onShareRefused=function(kind){
    var text=kind==='text', large=kind==='large', options=[];
    if(text&&P.lastSharedText())options.push({label:'انسخ نص المستند',fn:function(){
      var t=P.lastSharedText();if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(function(){P.toast('اتنسخ النص.');},function(){showCopyText(t);});}else showCopyText(t);
    }});
    if(!text&&P.can('backups'))options.push({label:'افتح النسخ الاحتياطية',fn:function(){go('#/backups');}});
    P.sheet({title:'المشاركة ما كملتش',text:text?'المستند محفوظ. تقدر تنسخ النص وتبعته بنفسك.':large?'ملف النسخة أكبر من حد المشاركة. النسخة المشفرة لسه محفوظة على الموبايل.':'النسخة المشفرة لسه محفوظة على الموبايل. تقدر تحاول تبعتها تاني من النسخ الاحتياطية.',options:options});
  };
  function showCopyText(t){P.sheet({title:'نص المستند',text:'حدد النص وانسخه.',options:[]});var wrap=document.querySelector('#sheet .sheet');if(wrap){var el=document.createElement('textarea');el.readOnly=true;el.value=t;el.rows=5;el.style.width='100%';wrap.insertBefore(el,wrap.querySelector('#sheetCancel'));el.focus();el.select();}}
  window.__onBtStatus=function(state){if(parse().name==='printers')render();P.toast(state==='denied'?'إذن البلوتوث مرفوض. افتح إذن الأجهزة القريبة، أو استخدم طباعة أندرويد.':state==='allowed'?'اتفتح إذن البلوتوث. اختار الطابعة وجرّب تاني.':'إعدادات البلوتوث مش متاحة. تقدر تستخدم طباعة أندرويد.');};


  /* ---------------- ledgers and statements ---------------- */
  function stmtRange() {
    var r = S.ui.stmtRange || 'year';
    var t = P.todayISO();
    if (r === 'month') return { from: t.slice(0, 8) + '01', to: t };
    if (r === 'year') return { from: t.slice(0, 4) + '-01-01', to: t };
    if (r === 'all') return { from: '', to: t };
    return { from: t.slice(0, 8) + '01', to: t };
  }
  function money2(v) { return money(Math.abs(v || 0)); }

  function stmtTitle(kind) {
    return { journal: 'دفتر اليومية', trial: 'ميزان المراجعة', income: 'قائمة الدخل', balance: 'الميزانية العمومية', cash: 'التدفق النقدي' }[kind] || 'تقرير';
  }
  function stmtPrintHTML(kind) {
    var rg = stmtRange(), cur = S.settings.currency || 'ج.م';
    var s = S.settings;
    var head = '<div class="print-head"><h2>' + esc(s.shopName || 'سوفت دريمز') + '</h2>' +
      '<div>' + esc(stmtTitle(kind)) + '</div>' +
      '<div>' + (rg.from ? P.fmtDate(rg.from) + ' — ' : '') + P.fmtDate(rg.to) + '</div></div>';
    var rows = '', foot = '';
    var line = function (a, b, c) { return '<tr><td>' + esc(a) + '</td><td>' + (b == null ? '' : money(b)) + '</td><td>' + (c == null ? '' : money(c)) + '</td></tr>'; };
    if (kind === 'journal') {
      var jr=P.journalDisplay(rg.from,rg.to);
      rows = jr.map(function (r) {
        return '<tr><td>' + P.fmtDate(r.date) + '</td><td>' + esc(r.ref || '') + '</td><td>' + esc(r.doc==='opening_display'?'المخزون / رأس المال':(r.name||P.accountName(r.code))) + '</td><td>' + (r.debit ? money(r.debit) : '') + '</td><td>' + (r.credit ? money(r.credit) : '') + '</td></tr>';
      }).join('');
      foot = '<tr><td colspan="3">الإجمالي</td><td>' + money(jr.reduce(function (a, r) { return a + r.debit; }, 0)) + '</td><td>' + money(jr.reduce(function (a, r) { return a + r.credit; }, 0)) + '</td></tr>';
      rows = '<tr><th>التاريخ</th><th>المستند</th><th>الحساب</th><th>مدين</th><th>دائن</th></tr>' + rows;
    } else if (kind === 'trial') {
      var tb = P.trialBalance(rg.from, rg.to);
      rows = '<tr><th>الحساب</th><th>مدين</th><th>دائن</th></tr>' + tb.rows.map(function (r) { return line(r.name + ' (' + r.code + ')', r.debit, r.credit); }).join('');
      foot = '<tr><td>الإجمالي</td><td>' + money(tb.debit) + '</td><td>' + money(tb.credit) + '</td></tr>' +
        (tb.balanced ? '' : '<tr><td colspan="3">الدفاتر مش متوازنة — الفرق ' + money(tb.diff) + ' ' + cur + '</td></tr>');
    } else if (kind === 'income') {
      var inc = P.incomeStatement(rg.from, rg.to);
      rows = '<tr><th>البيان</th><th>المبلغ</th><th></th></tr>' +
        line('إيرادات المبيعات', inc.revenue) + line('مرتجعات وخصومات', -inc.returns) +
        line('صافي المبيعات', inc.netSales) + line('تكلفة المبيعات', -inc.cogs) +
        line('الربح الإجمالي', inc.gross) +
        inc.expenses.map(function (e) { return line(e.name, -e.amount); }).join('') +
        line('إجمالي المصاريف', -inc.expensesTotal);
      foot = '<tr><td><b>صافي الربح</b></td><td colspan="2"><b>' + money(inc.net) + '</b></td></tr>';
    } else if (kind === 'balance') {
      var bs = P.balanceSheet(rg.to);
      rows = '<tr><th>البيان</th><th>المبلغ</th><th></th></tr>' +
        '<tr><td colspan="3"><b>الأصول</b></td></tr>' + (bs.assets || []).map(function (r) { return line(r.name, r.amount); }).join('') +
        line('إجمالي الأصول', bs.totalAssets) +
        '<tr><td colspan="3"><b>الالتزامات</b></td></tr>' + (bs.liabilities || []).map(function (r) { return line(r.name, r.amount); }).join('') +
        line('إجمالي الالتزامات', bs.totalLiabilities) +
        '<tr><td colspan="3"><b>حقوق الملكية</b></td></tr>' + (bs.equity || []).map(function (r) { return line(r.name, r.amount); }).join('') +
        line('إجمالي حقوق الملكية', bs.totalEquity);
      foot = bs.balanced === false ? '<tr><td colspan="3">الميزانية مش متوازنة — الفرق ' + money(bs.diff) + '</td></tr>' : '';
    } else {
      var cf = P.cashFlow(rg.from, rg.to);
      rows = '<tr><th>البيان</th><th>المبلغ</th><th></th></tr>' +
        '<tr><td colspan="3"><b>داخل</b></td></tr>' + cf.inflow.map(function (r) { return line(r.name, r.amount); }).join('') +
        '<tr><td colspan="3"><b>خارج</b></td></tr>' + cf.outflow.map(function (r) { return line(r.name, r.amount); }).join('');
      foot = '<tr><td><b>صافي الحركة النقدية</b></td><td colspan="2"><b>' + money(cf.net) + '</b></td></tr>';
    }
    return head + '<table class="print-table">' + rows + foot + '</table>' +
      '<div style="text-align:center;font-size:10px;margin-top:8px">' + esc(s.footer || '') + '</div>';
  }

  function stmtText(kind) {
    var rg = stmtRange();
    var lines = [(S.settings.shopName || 'سوفت دريمز') + ' — ' + stmtTitle(kind),
      (rg.from ? P.fmtDate(rg.from) + ' إلى ' : '') + P.fmtDate(rg.to)];
    if (kind === 'income') {
      var inc = P.incomeStatement(rg.from, rg.to);
      lines.push('صافي المبيعات: ' + money(inc.netSales), 'تكلفة المبيعات: ' + money(inc.cogs),
        'الربح الإجمالي: ' + money(inc.gross), 'المصاريف: ' + money(inc.expensesTotal), 'صافي الربح: ' + money(inc.net));
    } else if (kind === 'trial') {
      var tb = P.trialBalance(rg.from, rg.to);
      lines.push('مدين: ' + money(tb.debit), 'دائن: ' + money(tb.credit), tb.balanced ? 'الدفاتر متوازنة' : 'الفرق: ' + money(tb.diff));
    } else if (kind === 'balance') {
      var bs = P.balanceSheet(rg.to);
      lines.push('الأصول: ' + money(bs.totalAssets), 'الالتزامات: ' + money(bs.totalLiabilities), 'حقوق الملكية: ' + money(bs.totalEquity));
    } else if (kind === 'cash') {
      var cf = P.cashFlow(rg.from, rg.to);
      lines.push('صافي الحركة النقدية: ' + money(cf.net));
    } else {
      var jr=P.journalDisplay(rg.from,rg.to);
      var op=jr.find(function(r){return r.doc==='opening_display';});
      if(op)lines.push(op.ref+' ('+P.fmtDate(op.date)+'): مدين '+money(op.debit)+'، دائن '+money(op.credit));
      lines.push('عدد السطور: '+jr.length);
    }
    return lines.join('\n');
  }

  function viewStatements(kind, standalone) {
    var cur = S.settings.currency || 'ج.م';
    kind = kind || 'journal';
    if (['journal', 'trial', 'income', 'balance', 'cash'].indexOf(kind) < 0) kind = 'journal';
    var rg = stmtRange();
    var tabs = [['journal', 'دفتر اليومية'], ['trial', 'ميزان المراجعة'], ['income', 'قائمة الدخل'], ['balance', 'الميزانية'], ['cash', 'التدفق النقدي']];
    var html = head(standalone ? (kind === 'income' ? 'قائمة الدخل' : 'ميزان المراجعة') : 'الدفاتر والقوائم', 'من نفس دفتر واحد — كل رقم متطابق');
    if (!standalone) html += '<div class="sect"><div class="seg">' + tabs.map(function (t) {
      return '<button class="' + (kind === t[0] ? 'on' : '') + '" data-stmt="' + t[0] + '">' + t[1] + '</button>';
    }).join('') + '</div></div>';
    html += '<div class="sect"><div class="seg">' +
      [['month', 'الشهر'], ['year', 'السنة'], ['all', 'الكل']].map(function (x) {
        return '<button class="' + (rg && (S.ui.stmtRange || 'year') === x[0] ? 'on' : '') + '" data-stmtrange="' + x[0] + '">' + x[1] + '</button>';
      }).join('') + '</div>' +
      '<div style="font-size:11px;color:var(--muted);font-weight:700;margin-top:6px">' +
      (rg.from ? 'من ' + P.fmtDate(rg.from) + ' إلى ' + P.fmtDate(rg.to) : 'كل الفترات لحد ' + P.fmtDate(rg.to)) + '</div></div>';

    var body = '';
    if (kind === 'journal') {
      var jr=P.journalDisplay(rg.from,rg.to);
      var op=jr.find(function(r){return r.doc==='opening_display';});
      var recent=jr.filter(function(r){return r.doc!=='opening_display';}).slice(-120).reverse();
      if(op){var a=op.accounts['1200']||{debit:0,credit:0},c=op.accounts['3000']||{debit:0,credit:0};
        var opKeys=Object.keys(op.accounts||{});
        var opLegacy=opKeys.length<=2&&!opKeys.some(function(k){return k!=='1200'&&k!=='3000';});
        var opDetail=opKeys.map(function(k){var x=op.accounts[k];return '<div>'+esc(P.accountName(k))+' '+esc(k)+': مدين '+money(x.debit)+'، دائن '+money(x.credit)+'</div>';}).join('');
        body+='<div class="sect"><section class="card" data-opening-stock><b>'+(opLegacy?'رصيد افتتاحي للمخزون':'قيود افتتاحية للسنة الجديدة')+'</b><div>'+P.fmtDate(op.date)+' · مدين '+money(op.debit)+' · دائن '+money(op.credit)+' '+esc(cur)+'</div><details><summary>تفاصيل القيد</summary>'+opDetail+'<div>'+(op.through!==op.date?'تواريخ الأرصدة الأصلية من '+P.fmtDate(op.date)+' إلى '+P.fmtDate(op.through)+'. ':'')+'ده ترحيل أرصدة السنة السابقة، مش حركة جديدة.</div></details></section></div>';
      }
      body += '<div class="sect"><div class="card" style="padding:0">' +
        '<div class="print-table" style="font-size:11.5px">' +
        '<div style="display:flex;gap:6px;padding:8px 10px;border-bottom:1px solid var(--line);font-weight:800;color:var(--muted)">' +
        '<span style="flex:1">التاريخ</span><span style="flex:1.2">المستند</span><span style="flex:1.6">الحساب</span>' +
        '<span style="flex:1;text-align:left">مدين</span><span style="flex:1;text-align:left">دائن</span></div>' +
        (recent.length ? recent.map(function (r) {
          return '<div style="display:flex;gap:6px;padding:7px 10px;border-bottom:1px dotted var(--line)">' +
            '<span style="flex:1;color:var(--muted)">' + esc(P.fmtDate(r.date)) + '</span>' +
            '<span style="flex:1.2;font-weight:700">' + esc(r.ref || r.doc) + '</span>' +
            '<span style="flex:1.6">' + esc(r.name || P.accountName(r.code)) + '</span>' +
            '<span style="flex:1;text-align:left;direction:ltr">' + (r.debit ? money2(r.debit) : '—') + '</span>' +
            '<span style="flex:1;text-align:left;direction:ltr">' + (r.credit ? money2(r.credit) : '—') + '</span></div>';
        }).join('') : '<div class="empty" style="padding:20px"><p>مفيش حركات في الفترة دي.</p></div>') +
        '</div></div></div>';
      body += '<div class="sect"><div class="card"><div style="display:flex;justify-content:space-between;font-weight:800;font-size:13px">' +
        '<span>عدد السطور في الفترة</span><span>' + jr.length + '</span></div>' +
        '<div style="font-size:11px;color:var(--muted);margin-top:4px">آخر 120 سطر معروضين. الطباعة بتطلع الفترة كاملة.</div></div></div>';
    } else if (kind === 'trial') {
      var tb = P.trialBalance(rg.from, rg.to);
      body += '<div class="sect"><div class="card" style="border:2px solid ' + (tb.balanced ? '#2E9E63' : '#C44A3A') + ';background:' + (tb.balanced ? 'rgba(46,158,99,.08)' : 'rgba(196,74,58,.10)') + '">' +
        '<div style="font-size:12.5px;font-weight:800;color:' + (tb.balanced ? '#1F7A4C' : '#8E3327') + '">' + (tb.balanced ? 'الدفاتر متوازنة' : 'الدفاتر مش متوازنة') + '</div>' +
        '<div style="font-size:30px;font-weight:800;direction:ltr;margin-top:4px;color:' + (tb.balanced ? '#1F7A4C' : '#C44A3A') + '">' +
        money2(tb.balanced ? 0 : tb.diff) + '<span style="font-size:13px;font-weight:700"> ' + esc(cur) + '</span></div>' +
        '<div style="font-size:11.5px;color:var(--muted);font-weight:700">' + (tb.balanced ? 'الفرق بين المدين والدائن = صفر' : 'ده الفرق بين المدين والدائن — لازم يتقفل قبل أي تقرير') + '</div>' +
        '<div style="display:flex;justify-content:space-between;margin-top:10px;font-weight:800;font-size:13px;direction:ltr">' +
        '<span>' + money2(tb.debit) + '</span><span>' + money2(tb.credit) + '</span></div>' +
        '<div style="display:flex;justify-content:space-between;font-size:11px;color:var(--muted)"><span>إجمالي المدين</span><span>إجمالي الدائن</span></div>' +
        '</div></div>';
      body += '<div class="sect"><div class="card" style="padding:0">' +
        '<div style="display:flex;gap:6px;padding:8px 10px;border-bottom:1px solid var(--line);font-size:11px;font-weight:800;color:var(--muted)">' +
        '<span style="flex:2.2">الحساب</span><span style="flex:1;text-align:left">مدين</span><span style="flex:1;text-align:left">دائن</span><span style="flex:1;text-align:left">الرصيد</span></div>' +
        (tb.rows.length ? tb.rows.map(function (r) {
        return '<div style="display:flex;gap:6px;padding:8px 10px;border-bottom:1px dotted var(--line);font-size:12px">' +
          '<span style="flex:2.2;font-weight:700">' + esc(r.name) + ' <span style="color:var(--muted);font-weight:400">' + esc(r.code) + '</span></span>' +
          '<span style="flex:1;text-align:left;direction:ltr">' + (r.debit ? money2(r.debit) : '—') + '</span>' +
          '<span style="flex:1;text-align:left;direction:ltr">' + (r.credit ? money2(r.credit) : '—') + '</span>' +
          '<span style="flex:1;text-align:left;direction:ltr;font-weight:800">' + (r.balance ? money2(r.balance) : '0') + '</span></div>';
      }).join('') : '<div class="empty" style="padding:20px"><p>مفيش حركات في الفترة دي.</p></div>') + '</div></div>';
    } else if (kind === 'income') {
      var inc = P.incomeStatement(rg.from, rg.to);
      var row = function (label, val, opt) {
        opt = opt || {};
        return '<div style="display:flex;justify-content:space-between;padding:5px 0' +
          (opt.rule ? ';border-top:1px solid var(--line);font-weight:800;font-size:14px' : '') + '">' +
          '<span>' + esc(label) + '</span><b style="direction:ltr">' + (opt.neg ? '(' + money2(Math.abs(val)) + ')' : money2(val)) + '</b></div>';
      };
      body += '<div class="sect"><div class="card">' +
        '<div style="font-size:12px;font-weight:800;color:var(--muted);margin-bottom:6px">الإيرادات</div>' +
        row('إجمالي المبيعات', inc.grossSales) +
        row('الخصومات', inc.discounts, { neg: true }) +
        row('المرتجعات', inc.returns, { neg: true }) +
        row('صافي المبيعات', inc.netSales, { rule: true }) +
        '<div style="font-size:12px;font-weight:800;color:var(--muted);margin:10px 0 6px">تكلفة المبيعات</div>' +
        row('تكلفة البضاعة المباعة', inc.cogs, { neg: true }) +
        row('الربح الإجمالي', inc.gross, { rule: true }) +
        '<div style="font-size:12px;font-weight:800;color:var(--muted);margin:10px 0 6px">المصروفات</div>' +
        (inc.expenses.length ? inc.expenses.map(function (e) { return row(e.name, e.amount, { neg: true }); }).join('') : '<div style="font-size:12px;color:var(--muted);padding:3px 0">مفيش مصروفات في الفترة</div>') +
        row('إجمالي المصروفات', inc.expensesTotal, { neg: true }) +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-top:10px;padding:10px;border-radius:12px;background:' + (inc.net >= 0 ? 'rgba(46,158,99,.12)' : 'rgba(196,74,58,.12)') + '">' +
        '<b style="font-size:14px">' + (inc.net >= 0 ? 'صافي الربح' : 'صافي الخسارة') + '</b>' +
        '<b style="font-size:19px;direction:ltr;color:' + (inc.net >= 0 ? '#1F7A4C' : '#C44A3A') + '">' + (inc.net < 0 ? '−' : '') + money2(Math.abs(inc.net)) + ' ' + esc(cur) + '</b></div>' +
        '</div></div>';
    } else if (kind === 'balance') {
      var bs = P.balanceSheet(rg.to);
      var sect = function (title, rows, total) {
        return '<div class="sect"><div class="card"><div style="font-weight:800;margin-bottom:6px">' + esc(title) + '</div>' +
          (rows.length ? rows.map(function (r) {
            return '<div style="display:flex;justify-content:space-between;padding:4px 0;font-size:12.5px"><span>' + esc(r.name) + '</span><b style="direction:ltr">' + money2(r.amount) + '</b></div>';
          }).join('') : '<div style="font-size:12px;color:var(--muted)">مفيش أرصدة</div>') +
          '<div style="display:flex;justify-content:space-between;padding:7px 0;border-top:1px solid var(--line);font-weight:800"><span>الإجمالي</span><b style="direction:ltr">' + money2(total) + '</b></div></div></div>';
      };
      body += sect('الأصول', bs.assets || [], bs.totalAssets || 0);
      body += sect('الالتزامات', bs.liabilities || [], bs.totalLiabilities || 0);
      body += sect('حقوق الملكية', bs.equity || [], bs.totalEquity || 0);
      if (bs.balanced === false) {
        body += '<div class="sect"><div class="card"><div style="font-weight:800">الميزانية مش متوازنة</div><div style="font-size:12px;margin-top:4px">الفرق ' + money2(bs.diff) + ' ' + cur + ' — راجع الأرصدة الافتتاحية والحركات.</div></div></div>';
      }
    } else {
      var cf = P.cashFlow(rg.from, rg.to);
      body += '<div class="sect"><div class="card"><div style="font-weight:800;margin-bottom:6px">داخل</div>' +
        (cf.inflow.length ? cf.inflow.map(function (r) {
          return '<div style="display:flex;justify-content:space-between;padding:4px 0;font-size:12.5px"><span>' + esc(r.name) + '</span><b style="direction:ltr">' + money2(r.amount) + '</b></div>';
        }).join('') : '<div style="font-size:12px;color:var(--muted)">مفيش</div>') + '</div></div>';
      body += '<div class="sect"><div class="card"><div style="font-weight:800;margin-bottom:6px">خارج</div>' +
        (cf.outflow.length ? cf.outflow.map(function (r) {
          return '<div style="display:flex;justify-content:space-between;padding:4px 0;font-size:12.5px"><span>' + esc(r.name) + '</span><b style="direction:ltr">' + money2(r.amount) + '</b></div>';
        }).join('') : '<div style="font-size:12px;color:var(--muted)">مفيش</div>') + '</div></div>';
      body += '<div class="sect"><div class="card"><div style="display:flex;justify-content:space-between;font-weight:800;font-size:14px"><span>صافي الحركة النقدية</span><b style="direction:ltr">' + (cf.net < 0 ? '(' + money2(cf.net) + ')' : money2(cf.net)) + '</b></div></div></div>';
    }
    html += body;
    html += '<div class="sect" style="display:flex;gap:8px"><button class="btn btn-ghost" style="flex:1" data-act="stmtprint">اطبع</button>' +
      '<button class="btn btn-ghost" style="flex:1" data-act="stmtshare">شارك على واتساب</button></div>';
    return html;
  }

  /* ---------------- POS ---------------- */
  function homeGlyph(paths){return '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round">'+paths+'</svg>';}
  var HOME_ICONS={
    menu:homeGlyph('<path d="M4 6h16M4 12h16M4 18h16"/>'),
    mail:homeGlyph('<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 7 9-7"/>'),
    user:homeGlyph('<circle cx="12" cy="7" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2z"/>'),
    safe:homeGlyph('<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="12" cy="12" r="3"/><path d="M12 9v6m-3-3h6M5 20v2m14-2v2"/>'),
    search:homeGlyph('<circle cx="10.5" cy="10.5" r="6"/><path d="m15 15 5 5"/>'),
    returns:homeGlyph('<path d="M8 4 4 8l4 4M4 8h10a6 6 0 0 1 0 12h-4"/>')
  };
  function viewHome(){
    var cur = S.settings.currency || 'ج.م';
    var today = P.todayISO(), mStart = today.slice(0, 8) + '01';
    var tSum = P.summaryBetween(today, today);
    var mInc = P.incomeStatement(mStart, today);
    var tb = P.trialBalance('', today);
    var cash = 0;
    tb.rows.forEach(function (r) { if (r.code === '1000') cash = r.balance; });
    var owed = 0, due = 0;
    (S.customers || []).forEach(function (c) { var v = num(P.customerOwed(c.id)); if (v > 0) owed += v; });
    (S.suppliers || []).forEach(function (x) { var v = num(P.supplierOwed(x.name)); if (v > 0) due += v; });
    var low = P.lowStock().length;
    var bs = P.backupState ? P.backupState() : {};
    var card = function (label, value, unit, sub, route, tone) {
      return '<button type="button" class="dash-card' + (tone ? ' ' + tone : '') + '" data-go="' + route + '">' +
        '<span class="dc-l">' + esc(label) + '</span>' +
        '<span class="dc-v">' + value + (unit ? '<i>' + esc(unit) + '</i>' : '') + '</span>' +
        (sub ? '<span class="dc-s">' + sub + '</span>' : '') + '</button>';
    };
    /* هيدر الشاشة الأولى: بانر الشعار على خلفية فاتحة، بنسبه الطبيعية من غير قص ولا تمديد */
    var html = '<header class="qbrand">' +
      '<button type="button" class="qbrand-btn" data-go="#/more" aria-label="القائمة">' + HOME_ICONS.menu + '</button>' +
      '<img class="qbrand-logo" src="brand-header.webp" alt="سوفت دريمز ستور">' +
      '<button type="button" class="qbrand-btn" data-go="#/messages" aria-label="التنبيهات">' + HOME_ICONS.mail + '</button>' +
      '</header><div class="qrule"></div>';
    var ns = nowStamp();
    html += '<div class="qnow" style="padding:7px 16px 0;font-size:11.5px;font-weight:700;color:var(--muted)">' +
      '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px">' +
      '<span id="qNowDate">' + esc(ns.date) + '</span>' +
      '<span id="qNowTime" style="white-space:nowrap">' + esc(ns.time) + '</span></div>' +
      (ns.hijri ? '<div style="margin-top:2px;font-size:11px;opacity:.85"><span id="qNowHijri">' + esc(ns.hijri) + '</span></div>' : '') +
      '</div>';
    /* الشاشة الأولى على ستايل قيود: خلفية فاتحة، مربعات ٤ في السطر، أيقونة خط واسم تحتها، ومفيش بانرات ولا ألوان تقيلة */
    (function () {
      var bst = P.backupState ? P.backupState() : null;
      if (!bst || !bst.hasPass) return;
      var days = 0;
      if (bst.last) { try { days = Math.round((new Date(bst.today + 'T00:00:00') - new Date(bst.last + 'T00:00:00')) / 86400000); } catch (e) { days = 0; } }
      if (bst.err) {
        html += '<button type="button" class="qsum" style="width:calc(100% - 28px);display:flex;align-items:center;justify-content:space-between;gap:8px;text-align:right;color:#8C2F22;border-color:#E9BDB5;background:#FBE9E7" data-go="#/backups">' +
          '<span style="font-weight:800">النسخة الاحتياطية وقفت — اضغط وحاول تاني</span><span style="font-weight:800">النسخ ›</span></button>';
      } else if (!bst.last || days >= 3) {
        html += '<button type="button" class="qsum" style="width:calc(100% - 28px);display:flex;align-items:center;justify-content:space-between;gap:8px;text-align:right;color:#7A5300;border-color:#EBD3A4;background:#FDF3E0" data-go="#/backups">' +
          '<span style="font-weight:800">' + (bst.last ? 'آخر نسخة احتياطية من ' + days + ' يوم' : 'مفيش نسخة احتياطية لسه') + ' — اعمل واحدة النهاردة</span><span style="font-weight:800">النسخ ›</span></button>';
      }
    })();
    if (window.__updBadge) {
      html += '<button type="button" class="qsum" style="width:calc(100% - 28px);display:flex;align-items:center;justify-content:space-between;gap:8px;text-align:right;color:#7A5300;border-color:#EBD3A4;background:#FDF3E0" data-go="#/update">' +
        '<span style="font-weight:800">' + esc(window.__updBadge) + '</span><span style="font-weight:800">تحديث ›</span></button>';
    }
    /* الشكل الجديد: كارت المبيعات + رسم آخر ٧ أيام + مقارنة بأمس، وبعده أربع خدمات رئيسية */
    (function () {
      var days = [], i, d, v, max = 1;
      for (i = 6; i >= 0; i--) {
        d = new Date(today + 'T00:00:00'); d.setDate(d.getDate() - i);
        var ds = d.toISOString().slice(0, 10);
        v = num(P.summaryBetween(ds, ds).sales) || 0;
        if (v > max) max = v;
        days.push({ d: ds, v: v, lab: String(d.getDate()) });
      }
      var yest = days.length > 1 ? days[days.length - 2].v : 0;
      var growth = yest > 0 ? Math.round(((tSum.sales - yest) / yest) * 100) : 0;
      var cashToday = 0, creditToday = 0;
      (S.sales || []).forEach(function (x) {
        if (x.voided || String(x.date).slice(0, 10) !== today) return;
        if (x.payment === 'cash') cashToday += num(x.total); else creditToday += num(x.total);
      });
      var avg = tSum.count ? num(tSum.sales) / tSum.count : 0;
      var ns2 = nowStamp();
      var shown = days.slice().reverse();
      var bars = shown.map(function (x, k) {
        return '<div class="sdb' + (k === 0 ? ' on' : '') + '" style="height:' + Math.max(12, Math.round(x.v / max * 100)) + '%"></div>';
      }).join('');
      var labs = shown.map(function (x) { return '<span>' + x.lab + '</span>'; }).join('');
      html += '<div class="sdhero">' +
        '<div class="sdt">' +
          '<div class="sdl">مبيعات النهاردة</div>' +
          '<div class="sdv">' + money2(tSum.sales) + '<i>' + esc(cur) + '</i></div>' +
          (yest > 0 ? '<div class="sdc">▲ ' + (growth >= 0 ? '+' : '') + growth + '%<span>عن أمس</span></div>' : '') +
        '</div>' +
        '<div class="sdch"><div class="sdbars">' + bars + '</div><div class="sdlabs">' + labs + '</div></div>' +
        '<div class="sdstats">' +
          '<div><span>عدد الفواتير</span><b>' + (tSum.count || 0) + '</b></div>' +
          '<div><span>متوسط الفاتورة</span><b>' + money2(avg) + '</b></div>' +
          '<div><span>المحصّل</span><b>' + money2(cashToday) + '</b></div>' +
        '</div></div>';
      html += '<div class="qsect">الخدمات الرئيسية</div><div class="sdsvc">' +
        '<button type="button" class="sdsc b1" data-go="#/pos">' + IC.cart + '<span class="t">البيع</span><span class="d">إنشاء فاتورة</span></button>' +
        '<button type="button" class="sdsc b2" data-go="#/buy">' + IC.truck + '<span class="t">الشراء</span><span class="d">بضاعة من مورد</span></button>' +
        '<button type="button" class="sdsc b3" data-go="#/reports">' + IC.chart + '<span class="t">الحسابات</span><span class="d">القيود والتقارير</span></button>' +
        '<button type="button" class="sdsc b4" data-go="#/inventory">' + IC.box + '<span class="t">المخزون</span><span class="d">الأصناف والأرصدة</span></button>' +
        '</div>';
      if (owed > 0) {
        html += '<button type="button" class="sdalert" data-go="#/customers">' +
          '<b>مستحق على العملاء ' + money2(owed) + ' ' + esc(cur) + '</b>' +
          '<span>' + (S.customers || []).filter(function (c) { return num(P.customerOwed(c.id)) > 0; }).length + ' عميل محتاج متابعة</span></button>';
      }
    })();
    html += '<div class="qsect">البيع والشراء</div>';
    html += '<div class="qgrid">' +
      '<button type="button" class="qtile" data-go="#/pos">' + IC.cart + '<span>فاتورة بيع</span></button>' +
      '<button type="button" class="qtile" data-go="#/returns">' + HOME_ICONS.returns + '<span>مرتجع</span></button>' +
      '<button type="button" class="qtile" data-go="#/buy">' + IC.truck + '<span>شراء بضاعة</span></button>' +
      '<button type="button" class="qtile" data-go="#/expenses">' + IC.wallet + '<span>مصروف</span></button>' +
      '<button type="button" class="qtile" data-go="#/vouchers">' + IC.ticket + '<span>مقبوضات</span></button>' +
      '<button type="button" class="qtile" data-go="#/quotes">' + IC.tag + '<span>عرض سعر</span></button>' +
      '<button type="button" class="qtile" data-go="#/invoices">' + IC.doc + '<span>الفواتير</span></button>' +
      '<button type="button" class="qtile" data-act="newcustomer">' + HOME_ICONS.user + '<span>عميل جديد</span></button>' +
      '</div>';
    html += '<div class="qsect">المخزون والحسابات</div>';
    html += '<div class="qgrid">' +
      '<button type="button" class="qtile" data-go="#/inventory">' + IC.box + '<span>الأصناف</span></button>' +
      '<button type="button" class="qtile" data-go="#/product/new">' + IC.plus + '<span>إضافة صنف</span></button>' +
      '<button type="button" class="qtile" data-go="#/customers">' + HOME_ICONS.user + '<span>العملاء</span></button>' +
      '<button type="button" class="qtile" data-go="#/reports">' + IC.chart + '<span>التقارير</span></button>' +
      '<button type="button" class="qtile" data-go="#/ledger">' + IC.doc + '<span>دفتر اليومية</span></button>' +
      '<button type="button" class="qtile" data-go="#/audit">' + IC.shield + '<span>التدقيق</span></button>' +
      '<button type="button" class="qtile" data-go="#/backups">' + IC.box + '<span>النسخ الاحتياطية</span></button>' +
      '<button type="button" class="qtile" data-go="#/more">' + IC.dots + '<span>المزيد</span></button>' +
      '</div>';
    if (!bs.hasPass) html += '<div class="qnote">مفيش نسخة احتياطية بتتعمل. <button type="button" data-go="#/settings">حدد كلمة السر</button></div>';
    return html;
  }
  function viewSuppliers(){
    if(!P.can('buy'))return topbar()+lockCard('بيانات الموردين للمدير.');
    var seen=new Set();(S.suppliers||[]).forEach(function(x){if(x&&x.name)seen.add(String(x.name));});S.purchases.forEach(function(p){if(p.supplier)seen.add(String(p.supplier));});
    var names=Array.from(seen).sort(function(a,b){return a.localeCompare(b,'ar');});
    return head('الموردين','الأسماء المسجلة في المشتريات')+(names.length?'<div class="list">'+names.slice(0,150).map(function(n){return '<div class="row-item"><div class="info"><b>'+esc(n)+'</b></div></div>';}).join('')+'</div>':'<div class="empty"><h3>مفيش موردين مسجلين</h3><p>اسم المورد بيظهر هنا أول ما تسجّل فاتورة شراء باسمه.</p></div>');
  }
  function viewReturnsHub(){
    if(!P.can('return'))return topbar()+lockCard('المرتجعات بتحتاج صلاحية.');
    var invoices=P.byNewest(S.sales).filter(function(s){return !s.voided;}).slice(0,100);
    var cur=S.settings.currency||'ج.م';
    var rets=P.byNewest(S.returns||[]).slice(0,40);
    var html=head('مرتجعات','اختار الفاتورة الأصلية عشان تسجّل المرتجع')+(invoices.length?'<div class="list">'+invoices.map(function(s){return '<button class="row-item pos-return-link" data-go="#/return/'+esc(s.id)+'"><div class="info"><b>'+esc(s.no)+'</b><span>'+esc(s.customer||'عميل نقدي')+' • '+P.fmtDate(s.date)+'</span></div>'+IC.back+'</button>';}).join('')+'</div>':'<div class="empty"><h3>مفيش فواتير للمرتجعات</h3><p>سجّل البيع الأول، وبعدها اختار فاتورته من هنا.</p></div>');
    if(rets.length) html+='<div class="sect">'+sectHead('المرتجعات المسجلة','افتح المرتجع تشوفه أو تلغيه')+'</div><div class="list">'+rets.map(function(r){
      var dead=!!r.voided;
      return '<div class="row-item'+(dead?' is-void':'')+'" data-go="#/ret/'+esc(r.id)+'"><div class="info"><b'+(dead?' style="text-decoration:line-through"':'')+'>'+esc(r.no)+(dead?' • ملغي':'')+'</b><span>'+esc(r.customer||'عميل نقدي')+' • '+P.fmtDate(r.date)+' • فاتورة '+esc(r.saleNo||'')+'</span></div><div class="amt" style="direction:ltr;color:'+(dead?'var(--muted)':'#8E3327')+'">'+(dead?'':'− ')+money(r.total)+' '+cur+'</div>'+
        (!dead&&P.can('voidDoc')?'<button class="mini red" data-vret="'+esc(r.id)+'" aria-label="إلغاء المرتجع">'+IC.trash+'</button>':'')+'</div>';
    }).join('')+'</div>';
    return html;
  }
  function viewReturnDoc(id) {
    if(!P.can('return'))return topbar()+lockCard('المرتجعات بتحتاج صلاحية.');
    var r=(S.returns||[]).filter(function(x){return x.id===id;})[0];
    if(!r)return topbar()+'<div class="empty"><h3>المرتجع مش موجود</h3></div>';
    var cur=S.settings.currency||'ج.م';
    var html=head('مرتجع '+r.no, P.fmtDate(r.date)+' '+P.fmtTime(r.ts));
    html+='<div style="padding:14px 16px 30px">';
    if(r.voided) html+='<div class="warn" style="margin-bottom:10px">المرتجع ده ملغي'+(r.voidReason?' — '+esc(r.voidReason):'')+(r.voidRef?' • '+esc(r.voidRef):'')+'</div>';
    html+='<div class="card">';
    if(r.customer) html+='<div style="font-size:13px;font-weight:800;margin-bottom:6px">'+esc(r.customer)+'</div>';
    html+=(r.lines||[]).map(function(l){return '<div style="display:flex;justify-content:space-between;font-size:13px;padding:5px 0;border-bottom:1px dotted var(--line)"><span>'+esc(l.name)+' × '+l.qty+'</span><span>'+money(l.total)+' '+cur+'</span></div>';}).join('');
    html+='<div style="display:flex;justify-content:space-between;font-size:15px;font-weight:800;margin-top:10px"><span>إجمالي المرتجع</span><span>'+money(r.total)+' '+cur+'</span></div>';
    html+='<div style="font-size:11.5px;color:var(--muted);margin-top:6px">'+esc(P.payName((S.sales.filter(function(s){return s.id===r.saleId;})[0]||{}).payment||'cash'))+' • مدفوع '+money(r.paid||0)+' — على الحساب '+money(r.credit||0)+'</div>';
    html+='<div style="font-size:11.5px;color:var(--muted);margin-top:4px">الفاتورة الأصلية: '+esc(r.saleNo||'')+'</div></div>';
    if(r.saleId) html+='<div style="display:flex;gap:8px;margin-top:12px"><button class="btn btn-ghost" style="flex:1" data-go="#/invoice/'+esc(r.saleId)+'">افتح الفاتورة الأصلية</button>'+
      (!r.voided&&P.can('voidDoc')?'<button class="btn btn-danger" style="flex:1" data-vret="'+esc(r.id)+'">'+IC.trash+' إلغاء المرتجع</button>':'')+'</div>';
    else if(!r.voided&&P.can('voidDoc')) html+='<button class="btn btn-danger btn-block" style="margin-top:12px" data-vret="'+esc(r.id)+'">'+IC.trash+' إلغاء المرتجع</button>';
    html+='</div>';
    return html;
  }
  function viewMessages(){var b=P.backupState();return head('التنبيهات','تنبيهات الجهاز')+(b.hasPass&&b.today===b.last?'<div class="empty"><h3>مفيش تنبيهات جديدة</h3></div>':notices()+'<div style="padding:16px"><button class="btn btn-ghost btn-block" data-go="#/backups">النسخ الاحتياطية</button></div>');}





  /* ---------- قارئ الباركود ---------- */
  function viewScan() {
    var html = head('قارئ الباركود', 'الكاميرا بتفتح على الشاشة كلها وترجع بالكود');
    html += '<div style="padding:16px">' +
      '<button type="button" class="btn btn-gold btn-block" data-scan="q" style="padding:16px 0;font-size:15px">' + IC.scan + ' امسح باركود</button>' +
      '<div class="card" style="margin-top:14px;font-size:12px;color:var(--muted);font-weight:700;line-height:1.8">' +
      'الكاميرا بتفتح شاشة كاملة جوه التطبيق (من غير ما تخرج منه)، والكود بيرجع لشاشة البيع وينزل السطر زي زرار المسح اللي فوق خانة البحث.<br>' +
      'لو الصنف مش موجود في القائمة، البرنامج بيقولك ومابيضيفش سطر غلط.</div>' +
      '</div>';
    return html;
  }

  /* ---------- الحاسبة ---------- */
  function viewCalc() {
    var keys = ['7','8','9','÷','4','5','6','×','1','2','3','-','0','.','=','+'];
    var html = head('الحاسبة', 'حساب سريع من غير ما تسيب الفاتورة');
    html += '<div style="padding:14px 16px 30px">' +
      '<div class="card" style="text-align:end"><div id="calcOut" style="font-size:26px;font-weight:800;direction:ltr;min-height:34px">0</div></div>' +
      '<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:12px">' +
      keys.map(function (k) {
        var isOp = '÷×-+='.indexOf(k) >= 0;
        return '<button type="button" class="btn ' + (isOp ? 'btn-gold' : 'btn-ghost') + '" data-act="calcKey" data-ck="' + k + '" style="padding:14px 0;font-size:16px">' + k + '</button>';
      }).join('') +
      '<button type="button" class="btn btn-ghost" data-act="calcKey" data-ck="C" style="grid-column:span 2;padding:14px 0">مسح</button>' +
      '<button type="button" class="btn btn-ghost" data-act="calcKey" data-ck="back" style="grid-column:span 2;padding:14px 0">← امسح رقم</button>' +
      '</div></div>';
    return html;
  }
  /* حساب بسيط من غير eval: رقم، عملية، رقم */
  function calcEval(expr) {
    var m = String(expr).replace(/×/g, '*').replace(/÷/g, '/').match(/^(-?\d*\.?\d+)([-+*/])(-?\d*\.?\d+)$/);
    if (!m) return null;
    var a = Number(m[1]), b = Number(m[3]);
    if (!isFinite(a) || !isFinite(b)) return null;
    if (m[2] === '/' && b === 0) return null;
    var v = m[2] === '+' ? a + b : m[2] === '-' ? a - b : m[2] === '*' ? a * b : a / b;
    return Math.round(v * 1e6) / 1e6;
  }

  /* ---------- مسح المنتجات من القائمة ---------- */
  function viewClearProducts() {
    if (!P.can('products')) return head('مسح المنتجات من القائمة','') + lockCard('مسح المنتجات محتاج صلاحية المنتجات.');
    var all = (S.products || []).filter(function (p) { return !p.hidden; });
    var withH = all.filter(function (p) { return P.productHasHistory(p.id); });
    var noH = all.filter(function (p) { return !P.productHasHistory(p.id); });
    var html = head('مسح المنتجات من القائمة', 'بيتشالوا من شاشة البيع، والتاريخ يفضل زي ما هو');
    html += '<div style="padding:14px 16px 30px">' +
      '<div class="card"><b style="font-size:13px">' + all.length + ' صنف في القائمة</b>' +
      '<div style="font-size:12px;color:var(--muted);font-weight:700;margin-top:6px;line-height:1.7">' +
      '• ' + withH.length + ' صنف ليه حركة (بيع أو مرتجع أو حركة مخزن): بيتشال من شاشة البيع وقائمة المنتجات، وبيان الحركة بتاعه بيفضل في الحسابات والتقارير.<br>' +
      '• ' + noH.length + ' صنف من غير أي حركة: بيتشال من البيانات خالص.</div></div>';
    if (all.length) {
      html += '<button class="btn btn-danger btn-block" style="margin-top:14px" data-act="doclear">امسح كل المنتجات من القائمة</button>';
    } else {
      html += '<div class="empty"><h3>مفيش منتجات في القائمة</h3><p>كل المنتجات مشطولة خلاص.</p></div>';
    }
    html += '</div>';
    return html;
  }

  /* ---------- قائمة الشاشة الجانبية: تلات أقسام ---------- */
  function drawerRows() {
    var newest = null;
    try { newest = P.byNewest(S.sales).filter(function (s) { return !s.voided; })[0] || null; } catch (e) { newest = null; }
    var groups = [
      ['الفاتورة', [
        ['اعادة طباعة الفاتورة', newest ? '#/invoice/' + newest.id : '#/invoices', IC.print],
        ['عرض الفواتير', '#/invoices', IC.doc]
      ]],
      ['الأسعار والأصناف', [
        ['إضافة صنف', '#/product/new', IC.plus],
        ['مسح المنتجات من القائمة', '#/clearproducts', IC.trash]
      ]],
      ['أدوات', [
        ['الحاسبة', '#/calc', IC.calculator],
        ['الاستعلام عن الباقي عند العميل', '#/customers', HOME_ICONS.user],
        ['قارئ الباركود', '#/scan', IC.scan]
      ]]
    ];
    var html = '<div class="drw-h"><b>القائمة</b><button class="mini" data-drawer-close="1" aria-label="اقفل">' + IC.close + '</button></div>';
    groups.forEach(function (g) {
      html += '<div class="drw-sec">' + esc(g[0]) + '</div>';
      g[1].forEach(function (r) {
        html += '<button type="button" class="drw-row" data-go="' + r[1] + '">' + r[2] + '<span>' + esc(r[0]) + '</span></button>';
      });
    });
    return html;
  }
  function openDrawer() {
    var d = document.getElementById('drawer'), sc = document.getElementById('drawerScrim');
    if (!d) return;
    d.innerHTML = drawerRows();
    d.hidden = false; if (sc) sc.hidden = false;
    /* الأزرار بتترسم هنا بعد bind، فبنربط الضغط على الحاوية نفسها */
    d.onclick = function (e) {
      var t = e.target;
      if (t && t.closest('[data-drawer-close]')) { e.preventDefault(); closeDrawer(); return; }
      var r = t && t.closest('[data-go]');
      if (r) { e.preventDefault(); closeDrawer(); go(r.getAttribute('data-go')); }
    };
  }
  function closeDrawer() {
    var d = document.getElementById('drawer'), sc = document.getElementById('drawerScrim');
    if (d) d.hidden = true; if (sc) sc.hidden = true;
  }

  /* ---------- تعليق الفاتورة: أكتر من عميل في نفس الوقت ---------- */
  function holdFind(id) { var a = S.holds || []; for (var i = 0; i < a.length; i++) if (a[i].id === id) return i; return -1; }
  function holdTotal(h) {
    var sub = 0;
    (h.lines || []).forEach(function (l) { sub += num(l.price) * num(l.qty); });
    return Math.max(0, Math.round((sub - num(h.disc)) * 100) / 100);
  }
  function holdBill() {
    var cart = S.ui.cart || [];
    if (!cart.length) { P.toast('الفاتورة فاضية — مفيش حاجة تتعلّق'); return; }
    S.holds = S.holds || [];
    S.holds.push({
      id: 'h' + Date.now().toString(36) + Math.floor(Math.random() * 1e4).toString(36), at: Date.now(),
      no: S.ui.no || '', lines: JSON.parse(JSON.stringify(cart)), disc: num(S.ui.disc) || 0,
      customer: S.ui.customer || '', phone: S.ui.phone || '', tier: S.ui.tier || 'retail', payMethod: S.ui.payMethod || 'cash'
    });
    S.ui.cart = []; S.ui.disc = 0; S.ui.customer = ''; S.ui.phone = ''; S.ui.payAmt = null; S.ui.no = '';
    P.save(['holds']); render();
    P.toast('اتعلّقت — هتلاقيها في الشريط فوق');
  }
  function holdApply(idx) {
    var a = S.holds || [], h = a[idx];
    if (!h) return;
    a.splice(idx, 1);
    S.ui.cart = h.lines || []; S.ui.disc = num(h.disc) || 0;
    S.ui.customer = h.customer || ''; S.ui.phone = h.phone || '';
    S.ui.tier = h.tier || S.ui.tier; S.ui.payMethod = h.payMethod || S.ui.payMethod; S.ui.payAmt = null;
    P.save(['holds']); go('#/pos'); render();
    P.toast('رجعت الفاتورة المعلقة');
  }
  function holdResume(id) {
    var i = holdFind(id);
    if (i < 0) return;
    if ((S.ui.cart || []).length) {
      P.sheet({ title: 'فيه فاتورة مفتوحة', text: 'عندك ' + S.ui.cart.length + ' صنف على الشاشة دلوقتي. المعلقة هتاخد مكانها.',
        options: [
          { label: 'علّق الحالية وافتح المعلقة', fn: function () { holdBill(); var j = holdFind(id); if (j >= 0) holdApply(j); } },
          { label: 'امسح الحالية وافتح المعلقة', fn: function () { S.ui.cart = []; S.ui.disc = 0; S.ui.customer = ''; S.ui.phone = ''; holdApply(i); } },
          { label: 'رجوع', fn: function () { } }
        ] });
      return;
    }
    holdApply(i);
  }
  function holdDrop(id) {
    var i = holdFind(id);
    if (i < 0) return;
    var h = S.holds[i];
    P.sheet({ title: 'تمسح المعلقة؟', text: (h.lines || []).length + ' صنف بـ ' + money(holdTotal(h)) + ' ' + (S.settings.currency || 'ج.م') + '. مش هترجع.',
      options: [
        { label: 'امسحها', fn: function () { var j = holdFind(id); if (j >= 0) { S.holds.splice(j, 1); P.save(['holds']); render(); P.toast('اتمسحت'); } } },
        { label: 'رجوع', fn: function () { } }
      ] });
  }

  function viewPOS() {
    if(!P.can('sell'))return topbar()+lockCard('البيع محتاج صلاحية.');
    var cur = S.settings.currency || 'ج.م';
    var q = (S.ui.q || '').trim().toLowerCase();
    var list = q ? P.searchProducts(q, 40) : [];
    var near = (!list.length && q && q.length >= 3) ? P.fuzzyProducts(S.ui.q, 5) : [];
    var tier = ['wholesale','level3'].includes(S.ui.tier) ? S.ui.tier : 'retail';
    var tot = P.cartTotals(S.ui.cart, S.ui.disc || 0);
    var pmNow = S.ui.payMethod || 'cash';
    var html = '';
    /* 1) شريط علوي: رجوع، العنوان في النص، والقائمة */
    html += '<div class="sale-hdr"><button class="mini" data-back="1" aria-label="رجوع">' + IC.back + '</button>' +
      '<b>المبيعات</b><button class="mini" data-drawer="1" aria-label="القائمة">' + HOME_ICONS.menu + '</button></div>';
    /* 2) رقم الفاتورة وتاريخ الفاتورة في سطر واحد */
    var dISO = S.ui.date || P.todayISO();
    var dmy = dISO.slice(8, 10) + '/' + dISO.slice(5, 7) + '/' + dISO.slice(0, 4);
    html += '<div class="sale-meta"><label class="sm-field"><span>رقم الفاتورة</span>' +
      '<input id="sNo" type="text" inputmode="decimal" inputmode="numeric" autocomplete="off" value="' + esc(S.ui.no || (P.peekNo ? P.peekNo('sale') : '')) + '" placeholder="رقم الفاتورة"></label>' +
      '<label class="sm-field"><span>تاريخ الفاتورة</span>' +
      '<button type="button" class="date-field" id="sDate" data-date="' + esc(dISO) + '" dir="ltr">' + esc(dmy) + '</button></label></div>';
    /* 3) سطر الأدوات: باركود، بحث سريع، عميل، وخانة البحث */
    html += '<div class="sale-tools">' +
      '<button class="tool tool-lab" data-scan="q" aria-label="امسح الباركود">' + IC.scan + '<i>باركود</i></button>' +
      '<button class="tool tool-lab" data-act="picksku" aria-label="اختيار صنف للفاتورة">' + IC.box + '<i>اختيار صنف</i></button>' +
      '<input autocomplete="off" autocorrect="off" spellcheck="false" data-form-type="other" inputmode="search" id="q" class="tool-q" placeholder="ابحث بالاسم أو امسح الباركود" value="' + esc(S.ui.q) + '"></div>';
    /* 3ب) العميل المختار ظاهر على الشاشة من غير ما يفتح حاجة */
    if (S.ui.customer) {
      html += '<div class="sale-who"><span>' + HOME_ICONS.user + ' العميل: <b>' + esc(S.ui.customer) + '</b>' +
        (S.ui.phone ? ' <i dir="ltr">' + esc(S.ui.phone) + '</i>' : '') + '</span>' +
        '<button type="button" class="mini" data-act="clearCustomer" aria-label="شيل العميل">' + IC.close + '</button></div>';
    }
    /* 3ج) الفواتير المعلقة: ظاهرة على الشاشة قبل أي حاجة */
    var holdsList = S.holds || [];
    if (holdsList.length || (S.ui.cart && S.ui.cart.length)) {
      html += '<div class="holds-strip">';
      if (S.ui.cart && S.ui.cart.length) html += '<button type="button" class="hold-new" data-act="holdbill">علّق الفاتورة</button>';
      if (holdsList.length) {
        html += '<div class="hold-chips">' + holdsList.map(function (h, i) {
          return '<span class="hold-chip"><button type="button" class="hc-main" data-holdresume="' + esc(h.id) + '">' +
            '<b>معلقة ' + (i + 1) + '</b><i>' + (h.lines || []).length + ' صنف · ' + money(holdTotal(h)) + ' ' + esc(cur) + '</i>' +
            (h.customer ? '<u>' + esc(h.customer) + '</u>' : '') + '</button>' +
            '<button type="button" class="hc-x" data-holddel="' + esc(h.id) + '" aria-label="امسح المعلقة">' + IC.close + '</button></span>';
        }).join('') + '</div>';
      }
      html += '</div>';
    }
    /* 4) نتائج البحث: الضغط على الصنف بينزله سطر في الفاتورة */
    if (q) {
      if (list.length) {
        html += '<div class="sale-res">' + list.map(function (p) {
          var th = P.thumbSrc(p.image), av = P.qtyOf(p);
          return '<button class="resrow" data-add="' + esc(p.id) + '">' +
            (th ? '<span class="rthumb"><img src="' + th + '" alt=""></span>' : '<span class="rthumb ph">' + IC.box + '</span>') +
            '<span class="rname">' + esc(p.name) + '</span>' +
            '<span class="rprice">' + money(P.priceFor(p, tier)) + '</span>' +
            (av > 0 ? '<span class="av ok">متاح ' + P.fmtQty(av) + '</span>' : '<span class="av off">غير متوفر</span>') +
            '</button>';
        }).join('') + '</div>';
      } else if (!near.length) {
        html += '<div class="sale-res"><div class="sale-none">مفيش صنف بالاسم ده — جرّب جزء من الاسم أو امسح الباركود.</div>' +
          '<button type="button" class="btn btn-ghost btn-block" style="margin:6px 0 4px" data-act="quickadd">' + IC.plus + ' الصنف مش موجود؟ ضيفه بالسعر</button></div>';
      }
    }
    if (near.length) {
      html += '<div class="sale-res">' + near.map(function (x) {
        return '<div class="mrow" data-add="' + esc(x.p.id) + '" style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:9px 10px;border-bottom:1px dotted var(--line)">' +
          '<span style="font-size:12.5px;font-weight:700">' + esc(x.p.name) + '</span>' +
          '<span style="font-size:10.5px;color:var(--muted);font-weight:700">' + money(x.p.price) + ' ' + cur + '</span></div>';
      }).join('') + '</div>';
    }
    /* 5) جدول الفاتورة: المنتج | السعر | الكمية | الإجمالي */
    html += '<div class="sale-table"><div class="sale-thead"><span>المنتج</span><span>الكمية</span><span>السعر</span><span>الإجمالي</span><span></span></div>';
    if (!S.ui.cart.length) {
      html += '<div class="sale-empty">الفاتورة فاضية — ابحث باسم الصنف فوق أو امسح الباركود، والصنف هينزل هنا سطر.</div>';
    } else {
      html += S.ui.cart.map(function (l, i) {
        var qv = (l.qty === '' || l.qty == null) ? '' : l.qty;
        var pv = (l.price === '' || l.price == null) ? '' : l.price;
        var ld = Number(l.disc) || 0;
        var lt = (Number(qv) || 0) * (Number(pv) || 0) - ld;
        var lp = cartProduct(l.productId), lbc = lp && lp.barcode ? lp.barcode : '';
        return '<div class="sale-tr">' +
          '<button type="button" class="st-open" data-ldetails="' + i + '" data-hold="' + i + '" aria-label="اسم الصنف — اضغط تفتح بياناته، و٣ ثواني تمسح السطر"><b>' + esc(l.name) + '</b>' +
          (ld > 0 ? '<i class="st-disc">-' + money(ld) + '</i>' : '') + '</button>' +
          '<input class="st-in st-q" autocomplete="off" type="text" inputmode="decimal" dir="ltr" min="1" data-lq="' + i + '" value="' + esc(String(qv)) + '" aria-label="كمية السطر">' +
          '<input class="st-in st-p" autocomplete="off" type="text" inputmode="decimal" dir="ltr" min="0" data-lp="' + i + '" value="' + esc(String(pv)) + '" aria-label="سعر السطر">' +
          '<b class="st-tot" data-lt="' + i + '">' + money(lt) + '</b>' +
          '<span class="st-acts">' +
          '<button type="button" class="st-ic" data-lmenu="' + i + '" aria-label="تعديل السطر">' + IC.edit + '</button>' +
          '<button type="button" class="st-ic" data-ldetails="' + i + '" aria-label="بيانات الصنف">' + IC.doc + '</button>' +
          '<button type="button" class="st-ic danger" data-ldel="' + i + '" aria-label="امسح السطر">' + IC.trash + '</button>' +
          '</span></div>';
      }).join('');
    }
    /* 6) العميل + صنف جديد: بيظهروا بس لما الفاتورة يبقى فيها سطر */
    var hasLines = S.ui.cart.length > 0;
    /* العميل وطريقة الدفع ظاهرين على الشاشة دايماً، مش مستخبيين في قائمة */
    html += '<div class="sale-cust">' +
      '<div class="sc-head" style="margin-top:4px">طريقة الدفع</div>' +
      '<div class="sc-pay">' +
      '<button type="button" class="pay-pick' + (pmNow === 'cash' ? ' on' : '') + '" data-act="paycash">' + IC.wallet + '<span>نقدي</span></button>' +
      '<button type="button" class="pay-pick' + (pmNow === 'credit' ? ' on' : '') + '" data-act="paycredit">' + IC.doc + '<span>آجل (على الحساب)</span></button>' +
      '<button type="button" class="pay-more" data-act="otherpay">طرق دفع أخرى (محفظة / إنستاباي / بنكي)</button>' +
      '</div></div>';
    /* شريط الإجراءات: كل اللي محتاجه في الفاتورة ظاهر تحت بعضه */
    html += '<div class="sale-acts">' +
      '<button type="button" class="act-t" data-act="pickcustomer">' + HOME_ICONS.user + '<span>عميل</span></button>' +
      '<button type="button" class="act-t" data-act="saveandprint">' + IC.print + '<span>حفظ وطباعة</span></button>' +
      '<button type="button" class="act-t danger" data-act="cancelinvoice">' + IC.trash + '<span>إلغاء الفاتورة</span></button>' +
      '</div>';
    if (S.ui.quickform) {
      html += '<div class="sect"><div class="card" style="padding:12px">' +
        '<b style="font-size:13px;display:block;margin-bottom:6px">إضافة صنف للفاتورة</b>' +
        '<div class="field"><label for="qfName">اسم الصنف</label><input autocomplete="off" id="qfName" maxlength="80" placeholder="مثال: مكواة بخار"></div>' +
        '<div style="display:flex;gap:8px"><div class="field" style="flex:1"><label for="qfPrice">سعر البيع</label><input autocomplete="off" id="qfPrice" type="text" inputmode="decimal" dir="ltr"></div>' +
        '<div class="field" style="flex:1"><label for="qfCost">التكلفة</label><input autocomplete="off" id="qfCost" type="text" inputmode="decimal" dir="ltr"></div></div>' +
        '<div class="field"><label for="qfQty">الكمية الداخلة للمخزن</label><input autocomplete="off" id="qfQty" type="text" inputmode="decimal" dir="ltr" value="0"></div>' +
        '<div style="display:flex;gap:8px"><button class="btn btn-gold" style="flex:2" data-act="quickaddsave">احفظ وضيفه للفاتورة</button>' +
        '<button class="btn btn-ghost" style="flex:1" data-act="quickaddcancel">إلغاء</button></div>' +
        '<div class="note" style="font-size:10.5px">الصنف بيتسجل باسمه وسعره، والكمية بتدخل المخزن كرصيد افتتاحي.</div></div></div>';
    }
    /* 7) شريط الإجمالي الثابت فوق التابات */
    var hasDisc = Math.round(tot.sub*100) !== Math.round(tot.total*100);
    html += '<div class="sale-totalbar' + (hasDisc ? ' has-disc' : '') + '"><span class="stb-figs">' +
      '<span class="stb-row"><span class="stb-label">الإجمالي</span>' +
      '<b class="stb-box" id="sumTotal">' + money(tot.total) + '</b>' +
      '<span class="stb-cur">' + esc(cur) + '</span></span>' +
      (hasDisc
        ? '<span class="stb-row"><span class="stb-label2">قبل الخصم</span><b class="stb-box small" id="sumSub">' + money(tot.sub) + '</b><span class="stb-cur">' + esc(cur) + '</span>' +
          '<button type="button" class="stb-dline" data-act="openDiscount"><span>الخصم</span><b>−' + money(S.ui.disc) + '</b><i>' + esc(cur) + '</i></button></span>'
        : '') + '</span>' +
      '<span class="stb-acts">' +
      (Number(S.ui.disc) > 0 ? '' : '<button class="stb-disc" data-act="openDiscount">خصم</button>') +
      '<button class="stb-go" data-act="saveInvoice">' + IC.cart + '<span>حفظ الفاتورة</span></button></span></div>';
    return html;
  }

  function viewPay() {
    var cur = S.settings.currency || 'ج.م';
    if (!S.ui.cart.length) {
      return head('تحصيل', 'الفاتورة فاضية') + '<div class="empty"><h3>مفيش حاجة في الفاتورة</h3><p>ارجع للبيع وضيف الأصناف الأول.</p><button class="btn btn-gold" data-go="#/pos">ارجع للبيع</button></div>';
    }
    var t = P.cartTotals(S.ui.cart, S.ui.disc || 0);
    var m = S.ui.payMethod || 'cash';
    var meth = P.payMethod(m);
    var html = head('تحصيل', 'الإجمالي ' + money(t.total) + ' ' + cur);
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="card" style="display:flex;justify-content:space-between;align-items:center"><span style="font-size:12.5px;color:var(--muted);font-weight:700">الإجمالي المطلوب</span>' +
      '<b style="font-size:20px;color:var(--navy);direction:ltr">' + money(t.total) + ' ' + cur + '</b></div>';
    if (Number(S.ui.disc) > 0) {
      html += '<div class="card" style="margin-top:8px;font-size:12.5px;font-weight:700">' +
        '<div style="display:flex;justify-content:space-between"><span style="color:var(--muted)">قبل الخصم</span><b style="color:var(--ink);direction:ltr">' + money(t.sub) + ' ' + cur + '</b></div>' +
        '<div style="display:flex;justify-content:space-between;margin-top:4px"><span style="color:var(--muted)">الخصم</span><b style="color:#C44A3A;direction:ltr">−' + money(S.ui.disc) + ' ' + cur + '</b></div>' +
        '<button type="button" class="btn btn-ghost btn-block" style="margin-top:8px" data-act="openDiscount">عدّل الخصم</button></div>';
    } else {
      html += '<div style="margin-top:8px"><button type="button" class="btn btn-ghost btn-block" data-act="openDiscount">ضيف خصم على الفاتورة</button></div>';
    }
    html += '<div class="sect" style="padding:14px 0 4px">' + sectHead('طريقة الدفع', '') + '</div>';
    html += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">' + P.payOn().map(function (x) {
      var on = x.id === m;
      return '<button data-pay="' + esc(x.id) + '" style="text-align:right;padding:11px 12px;border-radius:14px;border:' + (on ? '2px solid #1D4FD8' : '1px solid #DCE7FB') + ';background:' + (on ? '#EEF3FC' : '#fff') + ';font-family:inherit;font-size:12.5px;font-weight:800;color:' + (on ? '#0F3AA8' : '#12325E') + '">' +
        esc(x.name) + (x.wallet ? '<div style="font-size:10px;font-weight:700;color:var(--muted);direction:ltr;text-align:right;margin-top:2px">' + esc(x.wallet) + '</div>' : '') + '</button>';
    }).join('') + '</div>';

    var paidNow = P.isCredit(m) ? 0 : t.total;
    if (!P.isCredit(m)) {
      html += '<div class="field" style="margin-top:14px"><label>المدفوع الآن (' + cur + ') — عدّله لو العميل دفع جزء</label>' +
        '<input autocomplete="off" id="payAmt" type="text" inputmode="decimal" dir="ltr" value="' + (S.ui.payAmt == null ? t.total : S.ui.payAmt) + '"></div>';
      html += '<div class="card" style="margin-top:2px;display:flex;justify-content:space-between"><span style="font-size:12.5px;color:var(--muted);font-weight:700">الباقي على الحساب</span>' +
        '<b id="payRest" style="font-size:15px;color:' + ((S.ui.payAmt == null ? t.total : num(S.ui.payAmt)) < t.total ? '#C44A3A' : 'var(--navy)') + ';direction:ltr">' +
        money(Math.max(0, t.total - (S.ui.payAmt == null ? t.total : num(S.ui.payAmt)))) + ' ' + cur + '</b></div>';
    } else {
      html += '<div class="note" style="margin-top:14px">الفاتورة كلها على حساب العميل. لازم تكتب اسمه تحت.</div>';
    }
    html += '<div class="field" style="margin-top:10px"><label>العميل (مطلوب لو فيه باقي)</label><input autocomplete="off" id="cName" list="custList" value="' + esc(S.ui.customer || '') + '" placeholder="اكتب اسم جديد أو اختار عميل"><datalist id="custList">' +
      S.customers.map(function (c) { return '<option value="' + esc(c.name) + '">' + esc(c.phone || '') + '</option>'; }).join('') + '</datalist></div>';
    html += '<div class="field" style="margin-top:6px"><label>تليفونه</label><input autocomplete="off" id="cPhone" type="tel" value="' + esc(S.ui.phone || '') + '" placeholder="01xxxxxxxxx"></div>';
    html += '<button class="btn btn-gold btn-block" style="margin-top:14px" data-act="confirmPay">سجّل الفاتورة واطبع</button>';
    html += '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-go="#/pos">رجوع للفاتورة</button>';
    html += '</div>';
    return html;
  }

  function checkout(payment) {
    var cur = S.settings.currency || 'ج.م';
    if (!S.ui.cart.length) { P.toast('الفاتورة فاضية'); return; }
    var bad = null;
    S.ui.cart.forEach(function (l) {
      var qn = Number(l.qty), pn = Number(l.price);
      if (l.qty === '' || l.qty == null || !isFinite(qn) || qn <= 0) bad = { name: l.name, why: 'qty' };
      else if (l.price === '' || l.price == null || !isFinite(pn) || pn < 0) bad = { name: l.name, why: 'price' };
    });
    if (bad) {
      P.toast(bad.why === 'qty'
        ? 'فيه سطر كمية فاضية أو صفر: ' + bad.name + '. اكتب كمية أكبر من صفر.'
        : 'فيه سطر سعره فاضي أو مش صح: ' + bad.name + '.');
      return;
    }
    var dEl = document.getElementById('sDate'), nEl = document.getElementById('sNo');
    if (dEl) S.ui.date = dEl.getAttribute('data-date') || S.ui.date || P.todayISO();
    if (nEl) S.ui.no = String(nEl.value || '').trim();
    S.ui.payMethod = payment || 'cash';
    S.ui.payAmt = null;
    go('#/pay');
  }

  /* ---------------- stock ---------------- */
  function viewInventory(){
    var cur = S.settings.currency || 'ج.م';
    var n = S.products.length;
    var value = 0, low = 0, out = 0;
    S.products.forEach(function (p) {
      var q = P.qtyOf(p);
      value += q * num(p.cost);
      if (q <= 0) out++; else if (P.isLow(p)) low++;
    });
    var html = head('المخزون', 'إدارة المنتجات والجرد');
    html += '<div class="sdstats3">' +
      '<div><span>الأصناف</span><b>' + n + '</b></div>' +
      '<div><span>قيمة المخزون</span><b>' + money2(value) + '</b></div>' +
      '<div><span>تحت الحد</span><b>' + (low + out) + '</b></div></div>';
    html += '<div class="sdwrap"><button type="button" class="sdlead" data-go="#/stock">' +
      '<span class="ic">' + HOME_ICONS.search + '</span>' +
      '<span class="tx"><b>عرض المنتجات</b><i>بحث بالاسم أو الباركود، أرصدة وحركة كل صنف</i></span>' +
      '<span class="go">›</span></button></div>';
    html += '<div class="sdgh"><h2>إضافة وتعديل</h2></div>';
    html += '<div class="sdrows">' +
      '<button type="button" class="sdrow" data-go="#/product/new"><span class="ic">' + IC.plus + '</span><span class="tx"><b>إضافة صنف</b><i>اسم، سعر، تكلفة، وباركود</i></span><span class="go">›</span></button>' +
      '<button type="button" class="sdrow" data-go="#/prices"><span class="ic">' + IC.edit + '</span><span class="tx"><b>تعديل أسعار المنتجات</b><i>تغيير أسعار مجموعة أصناف مرة واحدة</i></span><span class="go">›</span></button>' +
      '<button type="button" class="sdrow" data-go="#/categorynew"><span class="ic">' + IC.tag + '</span><span class="tx"><b>إضافة تصنيف جديد</b><i>تنظيم الأصناف تحت تصنيفات</i></span><span class="go">›</span></button>' +
      '<button type="button" class="sdrow" data-go="#/import"><span class="ic">' + IC.doc + '</span><span class="tx"><b>استيراد من ملف إكسل</b><i>إدخال أصناف بالجملة</i></span><span class="go">›</span></button>' +
      '</div>';
    html += '<div class="sdgh"><h2>الجرد</h2></div>';
    html += '<div class="sdrows"><button type="button" class="sdrow" data-go="#/count"><span class="ic">' + IC.box + '</span><span class="tx"><b>جرد المخزن يدوياً</b><i>عدّ فعلي وتسوية الفرق</i></span><span class="go">›</span></button></div>';
    return html;
  }
  function viewCategoryNew(){
    if(!P.can('editProduct'))return topbar()+lockCard('إضافة التصنيفات محتاجة صلاحية تعديل المنتجات.');
    var cats=P.categories();return head('إضافة تصنيف جديد','التصنيف بيظهر بعد كده في قائمة المنتج')+
      '<div class="sect"><div class="field"><label for="stockCategory">اسم التصنيف</label><input autocomplete="off" id="stockCategory" maxlength="70" placeholder="مثال: مفروشات"></div><button class="btn btn-gold btn-block" data-act="savecategory">حفظ التصنيف</button></div>'+
      (cats.length?'<div class="sect"><div class="card"><b>التصنيفات الموجودة</b><ul>'+cats.map(function(c){return '<li>'+esc(c)+'</li>';}).join('')+'</ul></div></div>':'');
  }
  function viewStock() {
    var cur = S.settings.currency || 'ج.م';
    var f = S.ui.filter || '';
    var sq = String(S.ui.sq || '').trim().toLowerCase();
    function minOf(p) { return P.minLevel(p); }
    var outCount = S.products.filter(function (p) { return P.qtyOf(p) <= 0; }).length;
    var list = S.products.filter(function (p) {
      if (p.hidden && !S.ui.showHidden) return false;
      var q = P.qtyOf(p);
      if (f === 'out' && q > 0) return false;
      if (f === 'low' && !P.isLow(p)) return false;
      if (f === 'nocost' && num(p.cost) > 0) return false;
      if (sq) {
        if (!P.matchProduct(p,sq)) return false;
      }
      return true;
    });
    var nearS = (!list.length && sq && sq.length >= 3) ? P.fuzzyProducts(S.ui.sq, 5) : [];
    var html=head('عرض المنتجات','المخزون والبحث بالاسم أو الباركود');
    html += '<div class="sect"><div class="searchbox">' +
      '<input autocomplete="off" id="sq" placeholder="دوّر بالاسم أو الباركود أو الموديل" value="' + esc(S.ui.sq || '') + '">' +
      '<button class="sbtn" data-say="sq" aria-label="دوّر بصوتك">' + IC.mic + '</button>' +
      '<button class="sbtn" data-scan="sq" aria-label="امسح الباركود">' + IC.scan + '</button></div></div>';
    html += '<div class="sect"><div class="seg">' +
      '<button class="' + (f === '' ? 'on' : '') + '" data-filter="">الكل (' + S.products.length + ')</button>' +
      '<button class="' + (f === 'out' ? 'on' : '') + '" data-filter="out">خلص (' + outCount + ')</button>' +
      '<button class="' + (f === 'low' ? 'on' : '') + '" data-filter="low">قرب يخلص (' + P.lowStock().length + ')</button>' +
      '<button class="' + (f === 'nocost' ? 'on' : '') + '" data-filter="nocost">من غير تكلفة (' + S.products.filter(function (p) { return !(num(p.cost) > 0); }).length + ')</button></div>' +
      (sq ? '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:8px">' + list.length + ' نتيجة لـ «' + esc(S.ui.sq) + '»</div>' : '') + '</div>';
    if (nearS.length) {
      html += '<div class="sect"><div class="card"><div style="font-size:12px;font-weight:800;margin-bottom:6px">أقرب أصناف للبحث:</div>' +
        nearS.map(function (x) {
          return '<div class="mrow" data-go="#/product/' + esc(x.p.id) + '" style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:9px 0;border-bottom:1px dotted var(--line)">' +
            '<span style="font-size:12.5px;font-weight:700">' + esc(x.p.name) + '</span>' +
            '<span style="font-size:10.5px;color:var(--muted);font-weight:700">' + P.fmtQty(P.qtyOf(x.p)) + ' متاح</span></div>';
        }).join('') + '</div></div>';
    }
    html += '<div class="sect">' + sectHead('المخزون', P.can('seeCost') ? '<span style="font-size:11px;color:var(--muted);font-weight:700">قيمة المخزون ' + money(P.stockValue()) + ' ' + cur + '</span>' : '') + '</div>';
    html += '<div style="padding:0 16px 12px"><button class="btn btn-gold btn-block" data-go="#/product/new">' + IC.plus + ' ضيف منتج</button></div>';
    var lim = num(S.ui.stockLimit) || 60;
    var shownList = list.slice(0, lim);
    if (!list.length) html += '<div class="empty"><h3>' + (sq ? 'مفيش صنف بالاسم ده' : f === 'out' ? 'مفيش أصناف خلصت' : f === 'low' ? 'مفيش أصناف قربت تخلص' : 'مفيش أصناف') + '</h3>' +
      '<p>' + (sq ? 'جرّب جزء من الاسم أو امسح الباركود.' : 'ضيف أول صنف بالباركود والسعر.') + '</p>' +
      (sq ? '<button class="btn btn-ghost" data-act="clearstockq">امسح البحث</button>' : '') + '</div>';
    else html += '<div class="list">' + shownList.map(function (p) {
      var low = P.isLow(p);
      var th = P.thumbSrc(p.image);
      return '<div class="row-item">' + (th ? '<div class="simg"><img src="' + th + '" alt=""></div>' : '') +
        '<div class="info"><b>' + esc(p.name) + '</b><span>' +
        (p.barcode ? 'باركود ' + esc(p.barcode) + ' • ' : '') + (P.can('seeCost') ? 'تكلفة ' + money(p.cost) + ' • ' : '') + 'بيع ' + money(p.price) + '</span></div>' +
        '<div style="text-align:center"><div class="amt" style="color:' + (low ? '#C44A3A' : 'var(--navy)') + '">' + P.qtyOf(p) + '</div><span style="font-size:9.5px;color:var(--muted)">' + (low ? 'قرب يخلص' : 'متاح') + '</span></div>' +
        '<button class="mini" data-label="' + esc(p.id) + '">' + IC.print + '</button>' +
        '<button class="mini" data-edit="' + esc(p.id) + '">' + IC.edit + '</button></div>';
    }).join('') + '</div>';
    if (list.length > shownList.length) html += '<div style="padding:10px 16px 20px"><button class="btn btn-ghost btn-block" data-act="morestock">اعرض المزيد (' + (list.length - shownList.length) + ' فاضل)</button></div>';
    return html;
  }

  var PRODUCT_FORM_IDS=['pBarcode','pName','pDesc','pPrice','pPrice2','pPrice3','pCost','pQty','pMin','pExpires','pTax','pCategory','pModel','pUnit'];
  var PRODUCT_COST_ENABLED=true;
  function brandsList() {
    var map = {}, out = [];
    (S.products || []).forEach(function (p) {
      var b = String((p && p.brand) || '').trim();
      if (!b) return;
      var k = b.toLowerCase();
      if (!map[k]) { map[k] = { name: b, items: [] }; out.push(map[k]); }
      map[k].items.push(p);
    });
    out.forEach(function (g) { g.items = P.byNewest ? P.byNewest(g.items) : g.items; });
    out.sort(function (a, b) { return a.name.localeCompare(b.name, 'ar'); });
    return out;
  }
  function brandOptions(sel) {
    var names = brandsList().map(function (g) { return g.name; });
    var s = String(sel || '').trim().toLowerCase();
    if (s && names.map(function (n) { return n.toLowerCase(); }).indexOf(s) < 0) names.push(String(sel).trim());
    return names.map(function (n) { return '<option value="' + esc(n) + '"></option>'; }).join('');
  }
  function viewBrands() {
    var cur = S.settings.currency || 'ج.م';
    var groups = brandsList();
    var total = groups.reduce(function (n, g) { return n + g.items.length; }, 0);
    var html = head('الماركات', 'أصنافك مجمّعة حسب الماركة');
    if (!groups.length) {
      html += '<div class="empty"><h3>مفيش ماركات مسجّلة</h3>' +
        '<p>الماركة اختيارية على الصنف. اكتبها في نموذج الصنف أو في بيانات الصنف، والأصناف اللي من غير ماركة مش بتظهر هنا.</p>' +
        '<button class="btn btn-gold" data-go="#/product/new">ضيف صنف بماركة</button></div>';
      return html;
    }
    html += '<div class="note">' + groups.length + ' ماركة، و' + total + ' صنف. الأصناف اللي من غير ماركة مش بتظهر هنا.</div>';
    groups.forEach(function (g) {
      html += '<div class="sect">' + sectHead(g.name, '<span style="font-size:11px;color:var(--muted);font-weight:700">' + g.items.length + ' صنف</span>') + '</div>';
      html += '<div class="list">' + g.items.map(function (p) {
        var av = P.qtyOf(p);
        return '<div class="row-item" data-go="#/product/' + esc(p.id) + '">' +
          '<div class="info"><b>' + esc(p.name || '') + '</b>' +
          '<span>' + (av > 0 ? 'متاح ' + P.fmtQty(av) + (p.unit ? ' ' + esc(p.unit) : '') : 'غير متوفر') + '</span></div>' +
          '<div style="text-align:center"><div class="amt">' + money(P.priceFor(p)) + '</div>' +
          '<span style="font-size:9.5px;color:var(--muted)">' + esc(cur) + '</span></div>' +
          '<button class="mini" data-edit="' + esc(p.id) + '" aria-label="تعديل الصنف">' + IC.edit + '</button></div>';
      }).join('') + '</div>';
    });
    return html;
  }

  function viewProductForm(id) {
    if(!P.can('editProduct'))return topbar()+lockCard('إضافة وتعديل الأصناف محتاج صلاحية.');
    var p = id && id !== 'new' ? P.productById(id) : null;
    var cur = S.settings.currency || 'ج.م';
    var photoKey=p?p.image:S.ui.newPhoto;
    var d=p||{}, showCost=PRODUCT_COST_ENABLED&&P.can('seeCost');
    function field(n,label,value,type,step){return '<div class="field"><label for="'+n+'">'+label+'</label><input autocomplete="off" id="'+n+'" type="'+(type||'text')+'"'+(step?' min="0" step="'+step+'" inputmode="decimal"':'')+' value="'+esc(value==null?'':value)+'"></div>';}
    var html=head(p?'تعديل صنف':'إضافة صنف','بيانات المنتج والسعر والمخزون')+'<div class="pos-product-form" data-form-key="'+esc(id||'new')+'">';
    html+='<div class="field"><label for="pBarcode">رقم المنتج (Barcode)</label><div class="pos-product-scan"><button type="button" class="btn btn-gold" data-scan="pBarcode">'+IC.scan+' قراءة</button><input id="pBarcode" autocomplete="off" value="'+esc(d.barcode||'')+'" placeholder="امسحه أو اكتبه"></div></div>';
    html+=field('pName','اسم المنتج',d.name||(!p&&S.ui.buyNew?S.ui.buyName:''));
    html+='<div class="field"><label for="pBrand">الماركة (اختياري)</label><input autocomplete="off" id="pBrand" list="brandOpts" value="'+esc(d.brand||'')+'" placeholder="مثال: بانوتكس"><datalist id="brandOpts">'+brandOptions(d.brand||'')+'</datalist><div class="hint">سيبها فاضية لو الصنف من غير ماركة. الأصناف من غير ماركة مش بتظهر في شاشة الماركات.</div></div>';
    html+='<div class="field"><label for="pDesc">الوصف</label><textarea id="pDesc" rows="3" maxlength="2000">'+esc(d.description||'')+'</textarea></div>';
    html+='<div class="pos-product-prices">'+field('pPrice','سعر البيع',d.price,'number','.01')+field('pPrice2','سعر البيع 2',num(d.price2)>0?d.price2:'','number','.01')+field('pPrice3','سعر البيع 3',num(d.price3)>0?d.price3:'','number','.01')+'</div>';
    html+='<div class="hint pos-products-price-help">السعر بعملة '+esc(cur)+'. سيب السعر 2 أو 3 فاضي لو مش بتستخدمه.</div>';
    if(showCost)html+=field('pCost','سعر الشراء - التكلفة',d.cost,'number','.01');
    html+=field('pQty','الكمية',p?P.qtyOf(p):'','number','.001');
    html+=field('pMin','حد الطلب (تنبيه عند وصول المنتج للكمية)',d.minQty,'number','.001');
    html+=field('pExpires','تاريخ الانتهاء',d.expiryDate,'date');
    html+=field('pTax','الضريبة TAX (%)',d.taxPct,'number','.01')+'<div class="hint">لو الخانة فاضية، بنستخدم ضريبة المتجر. اكتب 0 لو المنتج من غير ضريبة.</div>';
    html+='<button type="button" class="btn btn-gold btn-block pos-product-save" data-act="saveproduct">حفظ الصنف</button>';
    html+='<div class="field pos-product-photo"><label>صورة المنتج</label><div class="imgbox">'+(photoKey&&P.imgSrc(photoKey)?'<button type="button" class="pos-photo-open" data-photo-zoom aria-label="كبّر صورة المنتج"><img src="'+esc(P.imgSrc(photoKey))+'" alt="صورة الصنف"></button>':'<div class="imgempty">مفيش صورة</div>')+'</div><button type="button" class="btn btn-ghost" data-act="addphoto">'+(photoKey?'غيّر الصورة':'إضافة صورة')+'</button> '+(photoKey?'<button type="button" class="btn btn-danger" data-act="delphoto">مسح الصورة</button>':'')+(photoKey?'<div style="margin-top:8px"><button type="button" class="btn btn-ghost btn-block" data-act="enhancephoto">حسّن الصورة</button></div><div class="note" style="font-size:10.5px">تكبير بجودة عالية على الموبايل، مجانًا وبدون إنترنت.</div>':'')+'</div>';
    html+='<details class="pos-product-extra"><summary>حقول تانية وصورة المنتج</summary><div class="field"><label for="pCategory">التصنيف (اختياري)</label><select id="pCategory">'+catOptions(d.category||'')+'</select><div id="pCatNewWrap" hidden><input autocomplete="off" id="pCategoryNew" maxlength="70" placeholder="اسم التصنيف الجديد" style="margin-top:8px"><button class="btn btn-gold btn-block" style="margin-top:8px" data-act="newcatinline">حفظ التصنيف الجديد</button></div></div>';
    html+=field('pModel','الموديل (اختياري)',d.model)+field('pUnit','الوحدة',d.unit||'قطعة');
    html+='<div class="field"><button type="button" class="btn btn-ghost" data-act="gencode">توليد باركود</button></div></details>';
    if (p) html += '<button class="btn btn-primary btn-block" style="margin-top:10px" data-act="printlabel">' + IC.print + ' طباعة ملصق باركود</button>';
    if (p) html += '<button class="btn btn-danger btn-block" style="margin-top:10px" data-act="delproduct">امسح الصنف</button>';
    html += '</div>';
    return html;
  }

  /* ---------------- invoices ---------------- */
  function viewInvoices() {
    var cur = S.settings.currency || 'ج.م';
    var html = topbar();
    var allSales = P.byNewest(S.sales);
    var voidCount = S.sales.filter(function (s) { return s.voided; }).length;
    var liveCount = S.sales.length - voidCount;
    var showVoid = S.ui.showVoid === true;
    var rows = showVoid ? allSales : allSales.filter(function (s) { return !s.voided; });
    html += '<div class="sect">' + sectHead('الفواتير', '<span style="font-size:11px;color:var(--muted);font-weight:700">' + liveCount + ' فاتورة' + (voidCount ? ' • ' + voidCount + ' ملغية' : '') + '</span>') + '</div>';
    if (!S.sales.length) {
      html += '<div class="empty"><h3>مفيش فواتير لسه</h3><p>أول ما تحصّل بيع، الفاتورة تظهر هنا وتقدر تطبعها في أي وقت.</p>' +
        '<button class="btn btn-gold" data-go="#/pos">افتح البيع</button></div>';
      return html;
    }
    if (voidCount) {
      html += '<div style="padding:0 16px 10px"><button type="button" class="btn btn-ghost btn-block" data-act="togglevoid">' + (showVoid ? 'اخفي الملغية' : 'اعرض الملغية (' + voidCount + ')') + '</button></div>';
    }
    if (!rows.length) {
      html += '<div class="empty"><h3>مفيش فواتير ظاهرة</h3><p>كل الفواتير ملغية — دوس «اعرض الملغية» تشوفها.</p></div>';
      return html;
    }
    html += '<div class="list">' + pagedRows('inv', rows, function (s) {
      var canVoid = P.can('deleteInvoice') && !s.voided;
      return '<div class="row-item' + (s.voided ? ' is-void' : '') + '" data-open="' + esc(s.id) + '"><div class="info"><b>' + esc(s.no) + ' • ' + esc(s.customer || 'عميل نقدي') + '</b>' +
        '<span>' + P.fmtDate(s.date) + ' ' + P.fmtTime(s.ts) + ' • ' + esc(P.payName(s.payment)) + ' • ' + (s.lines || []).length + ' صنف' + (s.by ? ' • ' + esc(s.by) : '') + '</span>' +
        '<i class="sd-badge rowb ' + (s.voided ? 'v' : (num(s.paid) >= num(s.total) - 0.01 ? 'p' : 'c')) + '">' + (s.voided ? 'ملغاة' : (num(s.paid) >= num(s.total) - 0.01 ? 'مدفوعة' : 'آجلة')) + '</i></div>' +
        '<div class="amt"' + (s.voided ? ' style="text-decoration:line-through;color:var(--muted)"' : '') + '>' + money(s.total) + ' ' + cur + '</div>' +
        '<button class="mini" data-print="' + esc(s.id) + '" aria-label="طباعة">' + IC.print + '</button>' +
        (canVoid ? '<button class="mini red" data-vsale="' + esc(s.id) + '" aria-label="إلغاء الفاتورة">' + IC.trash + '</button>' : '') +
        '</div>';
    }, 40) + '</div>';
    return html;
  }

  /* ---------- معاينة الفاتورة بالمقاسات الثلاثة ---------- */
  function viewPreview(id) {
    var list = S.sales || [];
    var s = id ? list.filter(function (x) { return x.id === id; })[0] : list[list.length - 1];
    var paper = P.paperKey(S.ui.paper || S.settings.invoicePaper || 'a4');
    var html = head('معاينة الفاتورة', 'بالمقاس اللي هتطلع بيه');
    if (!s) {
      return html + '<div class="empty"><h3>مفيش فاتورة تعرضها</h3><p>اعمل فاتورة بيع الأول وبعدين ارجع هنا.</p><button class="btn btn-gold" data-go="#/pos">فاتورة بيع</button></div>';
    }
    html += '<div class="pv-tabs">' + ['58', '80', 'a4'].map(function (k) {
      return '<button type="button" class="pv-tab' + (k === paper ? ' on' : '') + '" data-paper-pick="' + k + '">' + (k === 'a4' ? 'A4' : k + ' مم') + '</button>';
    }).join('') + '</div>';
    var wmm = P.paperMeta()[paper].wmm;
    html += '<div class="pv-note">العرض الحقيقي ' + wmm + ' مم — اللي تحت هو اللي هيطلع من الطباعة' + (paper === 'a4' ? ' (مصغّر عشان يبان على الموبايل)' : '') + '.</div>';
    html += '<div class="pv-stage" id="pvStage" data-paper="' + paper + '"><div class="pv-sheet" id="pvSheet">' +
      P.invoiceHTML(s, 'system', '') + '</div></div>';
    html += '<div style="display:flex;gap:8px;margin:12px 16px 0"><button class="btn btn-ghost" style="flex:1" data-go="#/invoice/' + s.id + '">رجوع للفاتورة</button>' +
      '<button class="btn btn-gold" style="flex:1.2" data-act="printpreview">اطبع</button></div>';
    html += '<div style="padding:8px 16px 30px"><button class="btn btn-ghost btn-block" data-paper-set="' + paper + '">خلي ده مقاس الفواتير</button></div>';
    return html;
  }
  function fitPreview() {
    var stage = document.getElementById('pvStage'), sheet = document.getElementById('pvSheet');
    if (!stage || !sheet) return;
    var paper = P.paperKey(stage.getAttribute('data-paper'));
    var px = P.paperMeta()[paper].wmm * 96 / 25.4;
    var avail = Math.max(120, stage.clientWidth - 16);
    sheet.style.width = px + 'px';
    var h0 = sheet.offsetHeight;
    var k = Math.min(1, avail / px);
    sheet.style.transformOrigin = 'top right';
    sheet.style.transform = 'scale(' + k + ')';
    stage.style.height = Math.max(60, h0 * k + 12) + 'px';
  }

  function viewInvoice(id) {
    S.ui.openSale = id;
    var s = S.sales.filter(function (x) { return x.id === id; })[0];
    if (!s) return topbar() + '<div class="empty"><h3>الفاتورة مش موجودة</h3></div>';
    var cur = S.settings.currency || 'ج.م';
    var html = headLight('فاتورة ' + s.no, P.fmtDate(s.date) + ' ' + P.fmtTime(s.ts));
    html += '<div style="padding:14px 16px 30px"><div class="card">' +
      (s.customer ? '<div style="font-size:13px;font-weight:800;margin-bottom:6px">' + esc(s.customer) + (s.phone ? ' — ' + esc(s.phone) : '') + '</div>' : '') +
      (s.lines || []).map(function (l) {
        return '<div style="display:flex;justify-content:space-between;font-size:13px;padding:5px 0;border-bottom:1px dotted var(--line)">' +
          '<span>' + esc(l.name) + ' × ' + l.qty + '</span><span>' + money(l.price * l.qty) + ' ' + cur + '</span></div>';
      }).join('') +
      '<div style="display:flex;justify-content:space-between;font-size:15px;font-weight:800;margin-top:10px"><span>الإجمالي</span><span>' + money(s.total) + ' ' + cur + '</span></div>' +
      '<div style="font-size:11.5px;color:var(--muted);margin-top:6px">' + (s.by ? 'البائع: ' + esc(s.by) + ' • ' : '') + 'طريقة الدفع: ' + esc(P.payName(s.payment)) +
        '</div>' +
      '<div style="font-size:11.5px;color:var(--muted);margin-top:2px">' +
        (P.saleCreditNet(s) > 0 ? 'مدفوع <span dir="ltr">' + money(P.salePaid(s)) + '</span> ' + cur + ' • الباقي <span dir="ltr">' + money(P.saleCreditNet(s)) + '</span> ' + cur
          : (P.saleReturns(s).total > 0 ? 'مرتجع <span dir="ltr">' + money(P.saleReturns(s).total) + '</span> ' + cur + ' • الباقي <span dir="ltr">0</span> ' + cur : '')) + '</div></div>' +
      (s.voided ? '<div class="warn" style="margin-top:10px">الفاتورة دي ملغاة' + (s.voidReason ? ' — ' + esc(s.voidReason) : '') + (s.voidRef ? ' • ' + esc(s.voidRef) : '') + '</div>' : '') +
      retHTML(s) +
      '<div class="qsect">إجراءات الفاتورة</div><div class="qgrid">' +
      '<button type="button" class="qtile qt-primary" data-act="newinvoice">' + IC.plus + '<span>فاتورة جديدة</span></button>' +
      '<button type="button" class="qtile" data-act="printinvoice">' + IC.print + '<span>طباعة</span></button>' +
      '<button type="button" class="qtile" data-act="wainvoice">' + IC.upload + '<span>واتساب</span></button>' +
      '<button type="button" class="qtile" data-act="returnopen">' + HOME_ICONS.returns + '<span>مرتجع</span></button>' +
      '<button type="button" class="qtile" data-act="printinvoice2">' + IC.print + '<span>نسختين</span></button>' +
      '<button type="button" class="qtile" data-go="#/preview/' + s.id + '">' + IC.doc + '<span>معاينة الطباعة</span></button>' +
      (!s.voided ? '<button type="button" class="qtile" data-act="editsale">' + IC.edit + '<span>تعديل الفاتورة</span></button>' : '') +
      (P.can('deleteInvoice') && !s.voided ? '<button type="button" class="qtile qt-danger" data-act="voidinvoice">' + IC.trash + '<span>إلغاء الفاتورة</span></button>' : '') +
      '</div>' +
      (s.corrects ? '<div class="note" style="font-size:11px">دي تصحيح للفاتورة رقم ' + esc(String(s.correctionOf || s.corrects)) + ' — الأصل اتلغى بقيد عكسي.</div>' : '') +
      (s.correctedBy ? '<div class="note" style="font-size:11px">الفاتورة دي اتصححت بالفاتورة رقم ' + esc(String(s.correctedByNo || s.correctedBy)) + '.</div>' : '') +

      '</div>';
    return html;
  }

  function retHTML(s) {
    var rs = (S.returns || []).filter(function (r) { return r.saleId === s.id; });
    if (!rs.length) return '';
    var cur = S.settings.currency || 'ج.م';
    var canVoid = P.can('voidDoc') && !s.voided;
    return '<div class="card" style="margin-top:12px;background:rgba(196,74,58,.05);border-color:rgba(196,74,58,.25)">' +
      '<div style="font-size:12.5px;font-weight:800;color:#8E3327;margin-bottom:6px">مرتجع على الفاتورة دي</div>' +
      rs.map(function (r) {
        var dead = !!r.voided;
        return '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:12.5px;padding:4px 0' + (dead ? ';opacity:.6' : '') + '">' +
          '<button data-go="#/ret/' + esc(r.id) + '" style="flex:1;text-align:right;background:none;border:0;padding:0;font-family:inherit;font-size:12.5px;color:var(--ink);font-weight:' + (dead ? '600' : '800') + ';' + (dead ? 'text-decoration:line-through' : '') + '">' +
          esc(r.no) + ' • ' + r.lines.map(function (l) { return esc(l.name) + ' ×' + l.qty; }).join('، ') + '</button>' +
          '<span style="color:#8E3327;font-weight:800;direction:ltr">' + (dead ? '' : '- ') + money(r.total) + ' ' + cur + '</span>' +
          (dead ? '<span style="font-size:10.5px;font-weight:800;color:#8E3327;border:1px solid rgba(196,74,58,.4);border-radius:8px;padding:1px 6px">ملغي</span>'
                : (canVoid ? '<button class="mini red" data-vret="' + esc(r.id) + '" aria-label="إلغاء المرتجع">' + IC.trash + '</button>' : '')) +
          '</div>';
      }).join('') + '</div>';
  }

  function viewReturn(id) {
    if(!P.can('return'))return topbar()+lockCard('المرتجعات بتحتاج صلاحية.');
    var s = S.sales.filter(function (x) { return x.id === id; })[0];
    if (!s || s.voided) return topbar() + '<div class="empty"><h3>الفاتورة مش موجودة أو ملغاة</h3></div>';
    var cur = S.settings.currency || 'ج.م';
    var html = head('مرتجع من ' + s.no, 'اختار الكمية اللي رجعت');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="note">أي كمية ترجّعها بتزيد المخزون وبترجع الفلوس في الحسابات. مش هينفع ترجّع أكتر من اللي اتباع.</div>';
    var items=new Map();(s.lines||[]).forEach(function(l){var x=items.get(l.productId)||{name:l.name,productId:l.productId,qty:0};x.qty+=num(l.qty);items.set(l.productId,x);});
    html += Array.from(items.values()).map(function(l){
      var sold=num(l.qty),back=P.returnedQty(s.id,l.productId),left=Math.round((sold-back)*1000)/1000;
      return '<div class="card" style="margin-top:10px;opacity:' + (left <= 0 ? '.55' : '1') + '">' +
        '<div style="display:flex;justify-content:space-between;align-items:center">' +
        '<div><b style="font-size:13px">' + esc(l.name) + '</b><div style="font-size:11px;color:var(--muted)">اتباع ' + sold + ' • اترجع ' + back + ' • فاضل ' + left + '</div></div>' +
        (left > 0 ? '<input autocomplete="off" class="rqty" data-pid="' + esc(l.productId) + '" type="text" inputmode="decimal" dir="ltr" min="0" step="0.001" max="' + left + '" placeholder="0" style="width:74px;text-align:center;border:1.5px solid var(--line);border-radius:10px;padding:8px">' : '<span style="font-size:11px;color:#C44A3A;font-weight:800">اترجّع كله</span>') +
        '</div></div>';
    }).join('');
    html += '<button class="btn btn-gold btn-block" style="margin-top:14px" data-act="savereturn">تسجيل المرتجع</button>';
    html += '<button class="btn btn-ghost btn-block" style="margin-top:10px" data-back="1">رجوع للفاتورة</button></div>';
    return html;
  }

  /* ---------------- accounts ---------------- */
  function viewAccounts() {
    var cur = S.settings.currency || 'ج.م';
    var r = S.ui.range || 'today';
    var t = P.summary(r);
    var labels = [['today', 'النهاردة'], ['week', 'آخر 7 أيام'], ['month', 'آخر 30 يوم'], ['all', 'الكل']];
    var html = topbar();
    html += '<div class="sect"><div class="seg">' + labels.map(function (l) {
      return '<button class="' + (r === l[0] ? 'on' : '') + '" data-range="' + l[0] + '">' + l[1] + '</button>';
    }).join('') + '</div></div>';
    var prof = P.can('seeProfit'), cost = P.can('seeCost');
    html += '<div class="sect"><div class="grid2">' +
      '<div class="stat gold"><span>صافي المبيعات</span><b>' + money(t.netSales != null ? t.netSales : t.sales) + '</b></div>' +
      '<div class="stat"><span>عدد الفواتير</span><b>' + t.count + '</b></div>' +
      '<div class="stat"><span>إجمالي قبل الخصم</span><b>' + money(t.sales) + '</b></div>' +
      '<div class="stat"><span>خصومات ومرتجعات</span><b>' + money(t.discounts || 0) + '</b></div>' +
      (cost ? '<div class="stat"><span>تكلفة المبيعات</span><b>' + money(t.cogs) + '</b></div>' : '') +
      (prof ? '<div class="stat navy"><span>ربح المبيعات</span><b>' + money(t.gross) + '</b></div>' : '') +
      '<div class="stat"><span>المشتريات</span><b>' + money(t.purchases) + '</b></div>' +
      (prof ? '<div class="stat"><span>المصاريف</span><b>' + money(t.expenses) + '</b></div>' : '') +
      '<div class="stat"><span>نقدي في الدرج</span><b>' + money(t.cash) + '</b></div>' +
      '<div class="stat"><span>محصّل إلكتروني</span><b>' + money(t.electronic || 0) + '</b></div>' +
      '<div class="stat"><span>آجل مستحق</span><b>' + money(t.credit) + '</b></div>' +
      '</div></div>';
    var by = t.by || {};
    var mrows = P.payMethods().filter(function (m) { return by[m.id] != null && by[m.id] !== 0; }).map(function (m) {
      return '<div style="display:flex;justify-content:space-between;font-size:12.5px;padding:6px 0;border-bottom:1px dotted var(--line)">' +
        '<span style="font-weight:700;color:var(--muted)">' + esc(m.name) + (m.wallet ? ' — ' + esc(m.wallet) : '') + '</span>' +
        '<b style="direction:ltr;color:var(--navy)">' + money(by[m.id]) + ' ' + cur + '</b></div>';
    }).join('');
    if (mrows) html += '<div class="sect"><div class="card"><div style="font-size:12.5px;font-weight:800;margin-bottom:4px">كل طريقة دفع لوحدها</div>' + mrows +
      '<div style="display:flex;justify-content:space-between;font-size:13px;font-weight:800;margin-top:8px"><span>إجمالي المحصّل</span><span style="direction:ltr">' + money((t.cash || 0) + (t.electronic || 0)) + ' ' + cur + '</span></div></div></div>';
    if (prof) html += '<div class="sect"><div class="card" style="display:flex;justify-content:space-between;align-items:center">' +
      '<div><div style="font-size:11.5px;color:var(--muted);font-weight:700">صافي الربح بعد المصاريف</div>' +
      '<div style="font-size:22px;font-weight:800;color:' + (t.net >= 0 ? 'var(--navy)' : '#C44A3A') + ';direction:ltr;text-align:right">' + money(t.net) + ' ' + cur + '</div></div>' +
      '</div></div>';
    if (cost) html += '<div class="sect"><div class="card" style="display:flex;justify-content:space-between">' +
      '<span style="font-size:12.5px;color:var(--muted);font-weight:700">قيمة المخزون بسعر الشراء</span>' +
      '<b style="font-size:14px;color:var(--navy);direction:ltr">' + money(P.stockValue()) + ' ' + cur + '</b></div></div>';
    html += '<div class="sect"><button class="btn btn-gold btn-block" data-go="#/ledger">الدفاتر والقوائم — اليومية والميزان والدخل والميزانية</button></div>';
    html += '<div class="foot">الأرقام دي من الفواتير والمصاريف المسجلة على الموبايل</div>';
    return html;
  }

  /* ---------------- purchases ---------------- */
  function viewBuy() {
    if (!P.can('buy')) return topbar() + lockCard('شراء البضاعة للمدير.');
    var cur = S.settings.currency || 'ج.م';
    var d = S.ui.pdraft || (S.ui.pdraft = { supplier: '', lines: [] });
    var html = head('شراء', 'بضاعة داخلة وبتتضاف للمخزون');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="field"><label>المورد</label><input autocomplete="off" id="bSupplier" value="' + esc(d.supplier || '') + '" placeholder="اسم المورد (اختياري)"></div>';
    var taxRate = d.taxPct == null ? (num(S.settings.taxPct) || 0) : num(d.taxPct);
    html += '<div class="field"><label>ضريبة القيمة المضافة على الفاتورة %</label><input autocomplete="off" id="bTax" type="text" inputmode="decimal" dir="ltr" value="' + esc(taxRate ? taxRate : '') + '" placeholder="0"><div class="hint">سيبها فاضية لو المورد مش بيفصل ضريبة. الضريبة بتتسجل مدخلات على حساب الضريبة، والمخزون بيتقيّم بصافي السعر.</div></div>';
    html += '<div class="field"><label>أضف صنف للفاتورة</label>' +
      '<div style="display:flex;gap:8px"><input autocomplete="off" id="bProdName" list="prodList" value="' + esc(S.ui.buyName || '') + '" placeholder="اكتب اسم الصنف أو امسح الباركود" style="flex:1">' +
      '<button class="btn btn-ghost" data-act="newfrombuy" style="width:auto;padding:0 12px;font-size:12px;font-weight:800">' + IC.plus + ' إضافة صنف</button></div>' +
      '<datalist id="prodList">' + S.products.map(function (p) { return '<option value="' + esc(p.name) + '">' + esc(p.barcode || '') + '</option>'; }).join('') + '</datalist>' +
      '<div id="bSuggest"></div>' +
      '<div class="grid2" style="margin-top:8px"><input autocomplete="off" id="bQty" type="text" inputmode="decimal" value="' + esc(S.ui.buyQty == null ? '' : S.ui.buyQty) + '" placeholder="الكمية"><input autocomplete="off" id="bCost" type="text" inputmode="decimal" value="' + esc(S.ui.buyCost == null ? '' : S.ui.buyCost) + '" placeholder="سعر الشراء"></div>' +
      '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-act="addpurchase">أضف للفاتورة</button>' +
      '<div class="hint">لو الاسم مش موجود في الأصناف، التطبيق بيقترح تضيفه من هنا ويرجع للفاتورة على طول.</div></div>';
    if (d.lines.length) {
      html += '<div class="card" style="margin-bottom:10px">' + d.lines.map(function (l, i) {
        return '<div style="display:flex;justify-content:space-between;font-size:13px;padding:5px 0;border-bottom:1px dotted var(--line)">' +
          '<span>' + esc(l.name) + ' × ' + l.qty + '</span><span>' + money(l.cost * l.qty) + ' ' + cur + '</span></div>';
      }).join('') +
        (function () {
          var netSum = d.lines.reduce(function (a, l) { return a + l.cost * l.qty; }, 0);
          var taxSum = Math.round(netSum * taxRate) / 100;
          return '<div style="display:flex;justify-content:space-between;font-size:12.5px;margin-top:8px"><span>الصافي قبل الضريبة</span><span style="direction:ltr">' + money(netSum) + ' ' + cur + '</span></div>' +
            (taxSum ? '<div style="display:flex;justify-content:space-between;font-size:12.5px;margin-top:4px"><span>الضريبة (' + taxRate + '%)</span><span style="direction:ltr">' + money(taxSum) + ' ' + cur + '</span></div>' : '') +
            '<div style="display:flex;justify-content:space-between;font-weight:800;margin-top:8px"><span>إجمالي الفاتورة</span><span style="direction:ltr">' + money(netSum + taxSum) + ' ' + cur + '</span></div>';
        })() + '</div>';
      html += '<button class="btn btn-gold btn-block" data-act="savepurchase">حفظ الفاتورة وإضافة للمخزون</button>';
    }
    html += '</div>';
    html += '<div class="sect">' + sectHead('آخر فواتير الشراء', '') + '</div>';
    if (!S.purchases.length) html += '<div class="empty"><h3>مفيش مشتريات مسجلة</h3></div>';
    else html += '<div class="list">' + P.byNewest(S.purchases).slice(0, 20).map(function (p) {
      return '<div class="row-item"' + (p.voided ? ' style="opacity:.55"' : '') + '><div class="info"><b>' + esc(p.no) + ' • ' + esc(p.supplier || 'مورد') + (p.voided ? ' • ملغاة' : '') + '</b><span>' + P.fmtDate(p.date) + ' • ' + p.lines.length + ' صنف</span></div>' +
        '<div class="amt">' + money(p.total) + ' ' + cur + '</div>' +
        (p.voided ? '' : '<button class="mini" data-pret="' + esc(p.id) + '">' + IC.back + '</button>') + '</div>';
    }).join('') + '</div>';
    return html;
  }

  /* ---------------- expenses ---------------- */
  function viewExpenses() {
    if (!P.can('expenses')) return topbar() + lockCard('المصاريف للمدير.');
    var cur = S.settings.currency || 'ج.م';
    var r = S.ui.range || 'today';
    var list = P.byNewest(S.expenses.filter(function (e) { return P.inRange(e.date, r === 'all' ? 'all' : r); }));
    var total = list.reduce(function (a, e) { return a + num(e.amount); }, 0);
    var html = head('المصاريف', 'كل مصاريف المتجر');
    html += '<div style="padding:14px 16px 0">';
    html += '<div class="field"><label>البند</label><input autocomplete="off" id="eCat" placeholder="مثال: كهربا، إيجار، مواصلات"></div>';
    html += '<div class="grid2"><div class="field"><label>المبلغ (' + cur + ')</label><input autocomplete="off" id="eAmt" type="text" inputmode="decimal" dir="ltr" placeholder="0"></div>' +
      '<div class="field"><label>التاريخ</label><input autocomplete="off" id="eDate" type="date" value="' + P.todayISO() + '"></div></div>';
    html += '<div class="grid2"><div class="field"><label>ضريبة على المصروف %</label><input autocomplete="off" id="eTax" type="text" inputmode="decimal" placeholder="0" value="' + esc(num(S.settings.taxPct) || '') + '"></div><div class="field"><label>&nbsp;</label><div class="hint" style="font-size:10.5px;line-height:1.5">سيبها فاضية لو المصروف مش عليه ضريبة.</div></div></div>';
    var eAccs = P.expenseAccounts();
    if (eAccs.length > 1) {
      html += '<div class="field"><label>الحساب</label><select id="eAcc">' + eAccs.map(function (a) {
        return '<option value="' + esc(a.code) + '">' + esc((a.parent ? '— ' : '') + a.name) + '</option>';
      }).join('') + '</select></div>';
    }
    html += '<div class="field"><label>دفعت منين؟</label><select id="ePay">' +
      '<option value="cash">الصندوق (كاش)</option><option value="bank">البنك / البطاقة</option><option value="wallet">محفظة إلكترونية</option></select></div>';
    html += '<div class="field"><label>ملاحظة (اختياري)</label><input autocomplete="off" id="eNote"></div>';
    html += '<button class="btn btn-gold btn-block" data-act="addexpense">سجّل المصروف</button></div>';
    html += '<div class="sect">' + sectHead('المسجّل', '<span style="font-size:11px;font-weight:800;color:var(--gold-deep)">' + money(total) + ' ' + cur + '</span>') + '</div>';
    if (!list.length) html += '<div class="empty"><h3>مفيش مصاريف في الفترة دي</h3></div>';
    else html += '<div class="list">' + list.slice(0, 60).map(function (e) {
      var payTxt = e.method === 'bank' ? 'بنك' : e.method === 'wallet' ? 'محفظة' : 'كاش';
      if (num(e.tax)) payTxt += ' · ضريبة ' + money(num(e.tax));
      return '<div class="row-item"><div class="info"><b>' + esc(e.cat) + '</b><span>' + P.fmtDate(e.date) + ' • ' + payTxt + (e.note ? ' • ' + esc(e.note) : '') + '</span></div>' +
        '<div class="amt" style="color:#C44A3A">' + money(e.amount) + ' ' + cur + '</div>' +
        '<button class="mini red" data-delexp="' + esc(e.id) + '">' + IC.trash + '</button></div>';
    }).join('') + '</div>';
    return html;
  }

  /* ---------------- customers ---------------- */
  function viewCustomers() {
    var cur = S.settings.currency || 'ج.م';
    var html = topbar();
    html += '<div class="sect">' + sectHead('العملاء', '<span style="font-size:11px;color:var(--muted);font-weight:700">' + S.customers.length + ' عميل</span>') + '</div>';
    if (!S.customers.length) {
      html += '<div class="empty"><h3>مفيش عملاء مسجلين</h3><p>اكتب اسم العميل في شاشة البيع وهيتسجل هنا لوحده.</p></div>';
      return html;
    }
    html += '<div class="list">' + S.customers.map(function (c) {
      var owed = P.customerOwed(c.id);
      return '<div class="row-item" data-copen="' + esc(c.id) + '"><div class="info"><b>' + esc(c.name) + '</b><span>' +
        (c.phone ? esc(c.phone) + ' • ' : '') + P.customerSales(c.id).length + ' فاتورة</span></div>' +
        '<div class="amt" style="color:' + (owed > 0 ? '#C44A3A' : 'var(--navy)') + '">' + (owed > 0 ? money(owed) + ' ' + cur : 'مسدد') + '</div></div>';
    }).join('') + '</div>';
    return html;
  }

  function viewCustomer(id) {
    var c = S.customers.filter(function (x) { return x.id === id; })[0];
    if (!c) return topbar() + '<div class="empty"><h3>العميل مش موجود</h3></div>';
    var cur = S.settings.currency || 'ج.م';
    var sales = P.customerSales(id);
    var owed = P.customerOwed(id);
    var html = head(c.name, (c.phone ? c.phone + ' • ' : '') + sales.length + ' فاتورة');
    html += '<div style="padding:14px 16px 30px"><div class="grid2">' +
      '<div class="stat gold"><span>إجمالي المشتريات</span><b>' + money(sales.reduce(function (a, s2) { return a + num(s2.total); }, 0)) + '</b></div>' +
      '<div class="stat' + (owed > 0 ? ' navy' : '') + '"><span>آجل مستحق</span><b>' + money(owed) + '</b></div></div>';
    html += '<div class="card" style="margin-top:10px"><div style="display:flex;justify-content:space-between;align-items:center"><div><div style="font-size:11.5px;color:var(--muted);font-weight:700">نوع السعر</div>' +
      '<b style="font-size:13px">' + (P.customerTier(c) === 'wholesale' ? 'جملة' : 'قطاعي') + '</b></div>' +
      '<button class="btn btn-ghost" style="width:auto;padding:10px 14px" data-act="toggleTier">' + (P.customerTier(c) === 'wholesale' ? 'خلّيه قطاعي' : 'خلّيه جملة') + '</button></div></div>';
    if (owed > 0) {
      html += '<div class="card" style="margin-top:10px"><div style="font-size:12.5px;font-weight:800;margin-bottom:6px">تحصيل من الحساب</div>' +
        '<div class="field"><label>المبلغ (' + cur + ')</label><input autocomplete="off" id="colAmt" type="text" inputmode="decimal" dir="ltr" value="' + money(owed) + '"></div>' +
        '<div class="field"><label>طريقة الدفع</label><select id="colPay">' + P.payOn().filter(function (m) { return m.id !== 'credit'; }).map(function (m) { return '<option value="' + esc(m.id) + '">' + esc(m.name) + '</option>'; }).join('') + '</select></div>' +
        '<button class="btn btn-gold btn-block" data-act="collectcredit">سجّل التحصيل واطبع إيصال مقبوضات</button></div>';
    }
    html += '<div class="sect" style="padding:14px 0 6px">' + sectHead('فواتيره', '') + '</div>';
    if (!sales.length) html += '<div class="empty" style="padding:16px"><h3>مفيش فواتير</h3></div>';
    else html += sales.map(function (s3) {
      return '<div class="row-item" data-open="' + esc(s3.id) + '" style="margin-bottom:8px"><div class="info"><b>' + esc(s3.no) + '</b><span>' +
        P.fmtDate(s3.date) + ' ' + P.fmtTime(s3.ts) + ' • ' + (s3.payment === 'credit' ? 'آجل' : 'نقدي') + '</span></div>' +
        '<div class="amt">' + money(s3.total) + ' ' + cur + '</div></div>';
    }).join('');
    html += '</div>';
    return html;
  }

  /* ---------------- quotes ---------------- */
  function viewQuotes() {
    var cur = S.settings.currency || 'ج.م';
    var html = topbar();
    html += '<div class="sect">' + sectHead('عروض الأسعار', '<span style="font-size:11px;color:var(--muted);font-weight:700">' + S.quotes.length + ' عرض</span>') + '</div>';
    if (!S.quotes.length) {
      html += '<div class="empty"><h3>مفيش عروض أسعار</h3><p>من شاشة البيع، ضيف الأصناف واضغط «عرض سعر» — من غير ما يمس المخزون ولا الحسابات.</p>' +
        '<button class="btn btn-gold" data-go="#/pos">افتح البيع</button></div>';
      return html;
    }
    var names = { open: 'مفتوح', converted: 'اتحول لفاتورة', expired: 'منتهي' };
    html += '<div class="list">' + S.quotes.map(function (q) {
      var st = P.quoteStatus(q);
      return '<div class="row-item" data-qopen="' + esc(q.id) + '"><div class="info"><b>' + esc(q.no) + ' • ' + esc(q.customer || 'بدون اسم') + '</b>' +
        '<span>' + P.fmtDate(q.date) + ' ' + P.fmtTime(q.ts) + ' • ' + q.lines.length + ' صنف • ' + names[st] + '</span></div>' +
        '<div class="amt">' + money(q.total) + ' ' + cur + '</div></div>';
    }).join('') + '</div>';
    return html;
  }

  function viewQuote(id) {
    var q = S.quotes.filter(function (x) { return x.id === id; })[0];
    if (!q) return topbar() + '<div class="empty"><h3>العرض مش موجود</h3></div>';
    var cur = S.settings.currency || 'ج.م';
    var st = P.quoteStatus(q);
    var names = { open: 'مفتوح', converted: 'اتحول لفاتورة', expired: 'منتهي' };
    var html = head('عرض سعر ' + q.no, P.fmtDate(q.date) + ' ' + P.fmtTime(q.ts) + ' • ' + names[st]);
    html += '<div style="padding:14px 16px 30px"><div class="card">' +
      (q.customer ? '<div style="font-size:13px;font-weight:800;margin-bottom:6px">' + esc(q.customer) + (q.phone ? ' — ' + esc(q.phone) : '') + '</div>' : '') +
      q.lines.map(function (l) {
        return '<div style="display:flex;justify-content:space-between;font-size:13px;padding:5px 0;border-bottom:1px dotted var(--line)"><span>' + esc(l.name) + ' × ' + l.qty + '</span><span>' + money(l.price * l.qty) + ' ' + cur + '</span></div>';
      }).join('') +
      (num(q.tax)?'<div style="margin-top:8px">الضريبة: '+money(q.tax)+' '+cur+'</div>':'')+'<div style="display:flex;justify-content:space-between;font-size:15px;font-weight:800;margin-top:10px"><span>الإجمالي</span><span>' + money(q.total) + ' ' + cur + '</span></div></div>';
    if (st !== 'converted') {
      html += '<button class="btn btn-gold btn-block" style="margin-top:12px" data-act="qconvert">حوّله لفاتورة</button>';
    } else {
      html += '<button class="btn btn-ghost btn-block" style="margin-top:12px" data-act="qopeninvoice">افتح الفاتورة</button>';
    }
    html += '<div style="display:flex;gap:8px;margin-top:10px"><button class="btn btn-ghost" style="flex:1" data-act="qshare">مشاركة</button>' +
      '<button class="btn btn-ghost" style="flex:1" data-act="qprint">' + IC.print + ' طباعة</button></div></div>';
    return html;
  }


  /* ---------------- year end ---------------- */
  function viewYearClose() {
    if (!P.can('yearClose')) return topbar() + lockCard('الإقفال السنوي للمدير.');
    var cur = S.settings.currency || 'ج.م';
    var info = P.yearSummary();
    var t = info.summary;
    var html = head('الإقفال السنوي', 'سنة ' + info.year + ' من ' + P.fmtDate(info.start) + ' لـ ' + P.fmtDate(info.end));
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="field"><label>تاريخ آخر يوم في السنة المالية</label><input autocomplete="off" id="yClose" type="text" inputmode="decimal" dir="ltr" value="' + esc(S.settings.closeDate || '12-31') + '" placeholder="12-31" dir="ltr">' +
      '<div class="hint">افتراضي 31 ديسمبر. غيّره لو سنتك بتقفل في يوم تاني (مثال: 06-30).</div></div>';
    html += '<div class="sect" style="padding:8px 0 6px">' + sectHead('ملخص السنة اللي هتقفل', '') + '</div>';
    html += '<div class="grid2">' +
      '<div class="stat gold"><span>صافي المبيعات</span><b>' + money(t.netSales != null ? t.netSales : t.sales) + '</b></div>' +
      '<div class="stat"><span>خصومات ومرتجعات</span><b>' + money(t.discounts || 0) + '</b></div>' +
      '<div class="stat"><span>المشتريات</span><b>' + money(t.purchases) + '</b></div>' +
      '<div class="stat"><span>المصاريف</span><b>' + money(t.expenses) + '</b></div>' +
      '<div class="stat navy"><span>صافي الربح</span><b>' + money(t.net) + '</b></div>' +
      '<div class="stat"><span>المخزون بسعر الشراء</span><b>' + money(info.stockValue) + '</b></div>' +
      '<div class="stat"><span>آجل العملاء</span><b>' + money(info.creditOwed) + '</b></div>' +
      '</div>';
    html += '<div class="note" style="margin-top:12px">لما تقفل السنة: الأرشيف بيتكتب على الجهاز وبيتقرا تاني ويتأكد قبل أي مسح، وبعد كده بس الأرقام بتتقفل ومش هتتعدل، والتطبيق بيفتح السنة الجديدة بقيود افتتاحية حقيقية بالمبالغ: قيمة المخزون لكل صنف، والنقدية، ورصيد كل عميل وكل مورد، ورأس المال والأرباح المرحلة. لو تاريخ الإقفال لسه ما جاش، البيع بيكمل من نفس اليوم ومش بيتقفل في وشك. السنة المقفولة تفضل تتشاف في أي وقت.</div>';
    if (S.archives && S.archives[info.year]) {
      html += '<div class="card" style="margin-top:12px"><b>سنة ' + esc(info.year) + ' مقفولة ومحفوظة في الأرشيف</b>' +
        '<div style="color:var(--muted);font-size:12px;margin-top:4px">اتقفلت في ' + P.fmtDate(P.todayISO(S.archives[info.year].closedAt)) + ' • ' + ((S.archives[info.year].sales || []).length) + ' فاتورة. مفيش إقفال تاني لنفس السنة.</div>' +
        '<button class="btn btn-ghost btn-block" style="margin-top:10px" data-yopen="' + esc(info.year) + '">افتح أرشيف ' + esc(info.year) + '</button></div>';
    } else if (!S.sales.length && !S.ledger.length) {
      html += '<div class="note" style="margin-top:12px">مفيش فواتير ولا حركات في السنة دي — مفيش حاجة تتقفل.</div>';
    } else {
      html += '<button class="btn btn-gold btn-block" style="margin-top:12px" data-act="closeyear">اقفل سنة ' + info.year + ' وافتح ' + (info.year + 1) + '</button>';
    }
    html += '</div>';
    var rec = (P.recovered && P.recovered()) || {};
    var recKeys = Object.keys(rec);
    if (recKeys.length) {
      var recSales = (rec.sales && rec.sales.added) || 0, recLed = (rec.ledger && rec.ledger.added) || 0,
          recDrop = 0, recMove = 0, recNoDate = 0, recLines = [], moveLines = [];
      recKeys.forEach(function (k) { recDrop += (rec[k].dropped || 0); recMove += (rec[k].moved || 0); recNoDate += (rec[k].nodate || 0); });
      if (recSales) recLines.push(recSales + ' فاتورة');
      if (recLed) recLines.push(recLed + ' حركة دفتر');
      if (rec.returns && rec.returns.added) recLines.push(rec.returns.added + ' مرتجع');
      if (rec.vouchers && rec.vouchers.added) recLines.push(rec.vouchers.added + ' إيصال');
      if (rec.expenses && rec.expenses.added) recLines.push(rec.expenses.added + ' مصروف');
      html += '<div class="card" style="margin:0 16px 12px;border-color:#c9a24a"><b>رجعت بيانات من محاولة إقفال قديمة</b>' +
        '<div style="color:var(--muted);font-size:12px;margin-top:4px">' + (recLines.length ? recLines.join(' • ') : 'بيانات') + ' كانت مدفونة في تخزين الجهاز بعد إقفال فاشل على إصدار قديم.' +
        (recDrop ? ' و' + recDrop + ' صف موجود بالفعل في الأرشيف فمااتضافش تاني.' : '') +
        ' دفتر الحركات ممكن يكون ناقص — راجع السنة قبل ما تعتمد أرقامها.</div>' +
        (recMove ? '<div style="color:var(--muted);font-size:12px;margin-top:4px">و' + recMove + ' صف تاريخهم قبل بداية السنة (' + esc(S.settings.periodStart || '') + ') اتنقلوا لأرشيف سنتهم، ما بينهم ' +
          (rec.expenses && rec.expenses.moved ? rec.expenses.moved + ' مصروف' : '') +
          (rec.ledger && rec.ledger.moved ? (rec.expenses && rec.expenses.moved ? ' و' : '') + rec.ledger.moved + ' حركة دفتر' : '') +
          (rec.sales && rec.sales.moved ? (rec.expenses && rec.expenses.moved || rec.ledger && rec.ledger.moved ? ' و' : '') + rec.sales.moved + ' فاتورة' : '') +
          ' — عشان أرقام السنة الجديدة تبقى للسنة الجديدة بس.</div>' : '') +
        (function () {
          var u = (P.undated && P.undated()) || [], mir = 0;
          u.forEach(function (x) { if (x.mirror) mir++; });
          var real = u.length - mir;
          if (!real) return '';
          return '<div style="color:var(--muted);font-size:12px;margin-top:4px">و' + real + ' صف تاريخهم مش مقروء — سايبينه مكانه زي ما هو، وشوفهم تحت في «صفوف من غير تاريخ»' + (mir ? ' (وفيهم ' + mir + ' حركة دفتر مرتبطة بيهم)' : '') + '.</div>';
        })() +
        '</div>';
    }
    var und = (P.undated && P.undated()) || [];
    if (und.length) {
      var undVal = 0, undMirror = 0, undMirrorN = 0;
      und.forEach(function (u) {
        if (u.mirror) { undMirrorN++; return; }
        undVal += Math.abs(u.amount || 0);
      });
      var undReal = und.length - undMirrorN;
      html += '<div class="sect">' + sectHead('صفوف من غير تاريخ', undReal + ' صف') + '</div>' +
        '<div class="card" style="margin:0 16px"><b>' + undReal + ' صف ملهاش تاريخ محاسبي مقروء — الفلوس اللي فيها ' + money(undVal) + ' ' + cur + '</b>' +
        '<div style="color:var(--muted);font-size:12px;margin-top:4px">الصفوف دي مش بتتنقل ومش بتتحسب في أي سنة، ومش مخفية. حدد تاريخها عشان تدخل في حسابها الصح.</div>' +
        (undMirrorN ? '<div style="color:var(--muted);font-size:12px;margin-top:4px">منهم ' + undMirrorN + ' حركة دفتر هي قيد مصروف موجود فوق — بتتعرض عشان تتاريخ، وقيمتها مش متحسوبة تاني في المبلغ ده.</div>' : '') + '</div>';
      html += '<div class="list" style="margin-top:8px">' + und.slice(0, 40).map(function (u) {
        var when = u.ts ? P.fmtDate(P.todayISO(u.ts)) + ' ' + P.fmtTime(u.ts) : 'مفيش وقت';
        var fix = u.field === 'expenses'
          ? '<div style="display:flex;gap:6px;margin-top:6px"><input id="dx_' + esc(u.id) + '" autocomplete="off" dir="ltr" placeholder="2026-12-18" style="flex:1"><button class="btn btn-ghost" data-act="fixdate" data-id="' + esc(u.id) + '">حط التاريخ</button></div>'
          : '';
        return '<div class="row-item" style="display:block"><div class="info"><b>' + esc(u.kind) + ' • ' + esc(u.what || '—') + (u.mirror ? ' <span style="color:var(--muted);font-weight:400">(قيد مصروف — مش متحسوب مرتين)</span>' : '') + '</b>' +
          '<span>' + (u.amount ? money(u.amount) + ' ' + cur + ' • ' : '') + 'اتعمل ' + when + (u.id ? ' • ' + esc(u.id) : '') + '</span></div>' + fix + '</div>';
      }).join('') + (und.length > 40 ? '<div class="note" style="padding:8px 16px">بيظهر أول ٤٠ صف.</div>' : '') + '</div>';
    }
    var opening = (S.ledger || []).filter(function (r) { return String(r.type) === 'opening'; });
    if (opening.length) {
      var openDate = opening[0].date || '';
      var openQty = 0, openMoney = 0;
      opening.forEach(function (r) { openQty += num(r.qty); openMoney += num(r.amount); });
      html += '<div class="sect">' + sectHead('الأرصدة الافتتاحية اللي دخلت السنة دي', '') + '</div>' +
        '<div class="card" style="margin:0 16px"><b>من إقفال ' + esc(String(opening[0].ref || '').replace('OPEN-', '')) + ' بتاريخ ' + P.fmtDate(openDate) + '</b>' +
        '<div style="color:var(--muted);font-size:12px;margin-top:4px">' + opening.length + ' بند • كمية ' + P.fmtQty(openQty) + ' • آجل ' + money(openMoney) + ' ' + cur + '</div>' +
        '<div style="color:var(--muted);font-size:12px;margin-top:4px">دي أرصدة بداية السنة، جاية من إقفال السنة اللي قبلها — مش حركة جديدة.</div></div>';
    }
    var years = Object.keys(S.archives).sort().reverse();
    if (years.length) {
      html += '<div class="sect">' + sectHead('أرشيف السنوات', years.length + ' سنة') + '</div><div class="list">' + years.map(function (y) {
        var a2 = S.archives[y];
        var cnt = (a2.sales || []).length;
        return '<div class="row-item" data-yopen="' + esc(y) + '"><div class="info"><b>أرشيف سنة ' + esc(y) + '</b><span>اتقفلت في ' + P.fmtDate(P.todayISO(a2.closedAt)) + ' • ' + cnt + ' فاتورة' +
          ' • من ' + P.fmtDate(a2.start) + ' لـ ' + P.fmtDate(a2.end) + '</span></div><div class="amt">' + money(a2.summary && a2.summary.sales || 0) + '</div></div>';
      }).join('') + '</div>';
    }
    return html;
  }

  function viewYear(id, doc, docId) {
    var a2 = S.archives[id];
    if (!a2) return topbar() + '<div class="empty"><h3>السنة مش موجودة</h3></div>';
    var cur = S.settings.currency || 'ج.م';
    if (doc === 'inv') return viewArchInvoice(a2, docId);
    var t = a2.summary || {};
    var sales = a2.sales || [], rets = a2.returns || [], vou = a2.vouchers || [], exp = a2.expenses || [], led = a2.ledger || [];
    var q = String((S.ui.archq || {})[id] || '').trim();
    var rows = P.byNewest(sales).filter(function (s2) {
      if (!q) return true;
      var hay = ((s2.no || '') + ' ' + (s2.customer || '') + ' ' + (s2.date || '')).toLowerCase();
      return hay.indexOf(q.toLowerCase()) >= 0;
    });
    var html = head('أرشيف سنة ' + id, 'اتقفلت في ' + P.fmtDate(P.todayISO(a2.closedAt)) + ' • للقراءة بس');
    html += '<div style="padding:14px 16px 30px"><div class="grid2">' +
      '<div class="stat gold"><span>صافي المبيعات</span><b>' + money(t.netSales != null ? t.netSales : t.sales || 0) + '</b></div>' +
      '<div class="stat"><span>عدد الفواتير</span><b>' + sales.length + '</b></div>' +
      '<div class="stat"><span>مرتجعات</span><b>' + rets.length + '</b></div>' +
      '<div class="stat"><span>إيصالات ومدفوعات</span><b>' + vou.length + '</b></div>' +
      '<div class="stat"><span>مصاريف</span><b>' + exp.length + '</b></div>' +
      '<div class="stat navy"><span>حركات الدفتر</span><b>' + led.length + '</b></div>' +
      '<div class="stat"><span>المخزون وقت الإقفال</span><b>' + money(a2.stockValue || 0) + '</b></div>' +
      '<div class="stat"><span>آجل العملاء</span><b>' + money(a2.creditOwed || 0) + '</b></div>' +
      '</div>';
    if (a2.recovered) {
      html += '<div class="card" style="margin-top:12px;border-color:#c9a24a"><b>السنة دي مستعادة</b>' +
        '<div style="color:var(--muted);font-size:12px;margin-top:4px">اتجمعت من أجزاء كانت مدفونة بعد محاولة إقفال فاشلة على إصدار قديم. الفواتير كاملة (' + sales.length + ')، لكن دفتر الحركات ناقص — الأرصدة الافتتاحية اللي الإصدار القديم كتبها غطّت على جزء منه. الحركات الموجودة هنا ' + led.length + ' حركة، ومش كل حركة أصلية موجودة.</div></div>';
    }
    html += '<div class="note" style="margin-top:12px">السنة دي محفوظة في الأرشيف ومش بتتعدل، ومفيش حاجة بتتمسح منها. الفواتير والمرتجعات والإيصالات والمصاريف وكل حركة في الدفتر موجودة هنا زي ما كانت وقت الإقفال.</div>';
    html += '<div class="sect" style="padding:12px 0 6px">' + sectHead('فواتير السنة', rows.length + ' فاتورة') + '</div>';
    html += '<div style="display:flex;gap:8px;margin:0 0 10px"><input id="archq" autocomplete="off" placeholder="رقم الفاتورة أو اسم العميل أو التاريخ" value="' + esc(q) + '" style="flex:1">' +
      '<button class="btn btn-ghost" data-act="archsearch" data-year="' + esc(id) + '">ابحث</button></div>';
    if (!rows.length) {
      html += '<div class="empty"><h3>' + (q ? 'مفيش فاتورة بالبحث ده' : 'السنة دي مفيها فواتير') + '</h3></div>';
    } else {
      html += '<div class="list">' + pagedRows('arch' + id, rows, function (s2) {
        return '<div class="row-item" data-archopen="' + esc(id) + '|' + esc(s2.id) + '"><div class="info"><b>' + esc(s2.no) + ' • ' + esc(s2.customer || 'عميل نقدي') + '</b>' +
          '<span>' + P.fmtDate(s2.date) + ' • ' + esc(P.payName(s2.payment)) + ' • ' + (s2.lines || []).length + ' صنف' + (s2.voided ? ' • ملغاة' : '') + '</span></div>' +
          '<div class="amt">' + money(s2.total) + ' ' + cur + '</div></div>';
      }, 40) + '</div>';
    }
    if (rets.length) {
      html += '<div class="sect" style="padding:14px 0 6px">' + sectHead('المرتجعات', rets.length + '') + '</div><div class="list">' + rets.slice(0, 30).map(function (r2) {
        return '<div class="row-item"><div class="info"><b>' + esc(r2.no || r2.id) + '</b><span>' + P.fmtDate(r2.date) + ' • ' + esc(r2.customer || '') + '</span></div><div class="amt">' + money(r2.total) + ' ' + cur + '</div></div>';
      }).join('') + '</div>';
    }
    if (vou.length) {
      html += '<div class="sect" style="padding:14px 0 6px">' + sectHead('الإيصالات والمدفوعات', vou.length + '') + '</div><div class="list">' + vou.slice(0, 30).map(function (v2) {
        return '<div class="row-item"><div class="info"><b>' + esc(v2.no || v2.id) + '</b><span>' + P.fmtDate(v2.date) + ' • ' + (v2.kind === 'in' ? 'قبض' : 'صرف') + ' • ' + esc(v2.party || '') + '</span></div><div class="amt">' + money(v2.amount) + ' ' + cur + '</div></div>';
      }).join('') + '</div>';
    }
    if (exp.length) {
      html += '<div class="sect" style="padding:14px 0 6px">' + sectHead('المصاريف', exp.length + '') + '</div><div class="list">' + exp.slice(0, 30).map(function (e2) {
        return '<div class="row-item"><div class="info"><b>' + esc(e2.cat || 'مصروف') + '</b><span>' + P.fmtDate(e2.date) + '</span></div><div class="amt">' + money(e2.amount) + ' ' + cur + '</div></div>';
      }).join('') + '</div>';
    }
    if (led.length) {
      html += '<div class="sect" style="padding:14px 0 6px">' + sectHead('دفتر الحركات', led.length + ' حركة') + '</div><div class="list">' + led.slice(0, 30).map(function (l2) {
        return '<div class="row-item"><div class="info"><b>' + esc(l2.type || '') + ' • ' + esc(l2.name || '') + '</b><span>' + P.fmtDate(l2.date) + ' • ' + esc(l2.memo || '') + '</span></div><div class="amt">' + (num(l2.qty) ? P.fmtQty(l2.qty) : money(l2.amount) + ' ' + cur) + '</div></div>';
      }).join('') + (led.length > 30 ? '<div class="note" style="padding:8px 16px">بيظهر أول ٣٠ حركة — كل الحركات محفوظة في الأرشيف.</div>' : '') + '</div>';
    }
    html += '<div style="margin-top:16px"><button class="btn btn-ghost btn-block" data-go="#/yearclose">رجوع للإقفال السنوي</button></div></div>';
    return html;
  }

  function viewArchInvoice(a2, saleId) {
    var cur = S.settings.currency || 'ج.م';
    var s2 = (a2.sales || []).filter(function (x) { return x.id === saleId; })[0];
    if (!s2) return topbar() + '<div class="empty"><h3>الفاتورة مش في الأرشيف</h3><button class="btn btn-gold" data-go="#/year/' + esc(a2.year) + '">رجوع للأرشيف</button></div>';
    var paid = num(s2.paid), total = num(s2.total), left = Math.round((total - paid) * 100) / 100;
    var html = head('فاتورة ' + esc(s2.no) + ' • أرشيف ' + esc(a2.year), P.fmtDate(s2.date) + (s2.voided ? ' • ملغاة' : ''));
    html += '<div style="padding:14px 16px 30px"><div class="card">' +
      '<div><b>' + esc(s2.customer || 'عميل نقدي') + '</b>' + (s2.phone ? ' • ' + esc(s2.phone) : '') + '</div>' +
      '<div style="color:var(--muted);font-size:12px;margin-top:4px">' + esc(P.payName(s2.payment)) + ' • ' + (s2.lines || []).length + ' صنف' + (s2.by ? ' • ' + esc(s2.by) : '') + '</div></div>';
    html += '<div class="list" style="margin-top:10px">' + (s2.lines || []).map(function (l2) {
      return '<div class="row-item"><div class="info"><b>' + esc(l2.name || '') + '</b><span>' + P.fmtQty(l2.qty) + ' × ' + money(l2.price) + '</span></div><div class="amt">' + money(num(l2.qty) * num(l2.price)) + ' ' + cur + '</div></div>';
    }).join('') + '</div>';
    html += '<div class="grid2" style="margin-top:12px">' +
      '<div class="stat"><span>الإجمالي</span><b>' + money(total) + '</b></div>' +
      '<div class="stat"><span>المدفوع</span><b>' + money(paid) + '</b></div>' +
      '<div class="stat navy"><span>المتبقي</span><b>' + money(left) + '</b></div>' +
      '</div>';
    html += '<div class="note" style="margin-top:12px">الفاتورة دي من أرشيف سنة ' + esc(a2.year) + ' — للقراءة بس، ومش بتتعدل ومش بتتمسح.</div>';
    html += '<div style="margin-top:16px"><button class="btn btn-ghost btn-block" data-go="#/year/' + esc(a2.year) + '">رجوع لأرشيف سنة ' + esc(a2.year) + '</button></div></div>';
    return html;
  }

  /* ---------------- import products ---------------- */
  function viewImport() {
    if (!P.can('import')) return topbar() + lockCard('الاستيراد للمدير.');
    var html = head('استيراد منتجات', 'من ملف Excel أو CSV');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="note">بياخد ملف من أي برنامج تاني: الأعمدة بتتعرّف من عناوينها بالعربي أو الإنجليزي (اسم الصنف، الباركود أو الكود، سعر الشراء، سعر البيع، سعر الجملة، الكمية أو الرصيد، الوحدة، التصنيف، حد التنبيه، التاريخ). الأعمدة اللي مش مفهومة بتتجاهل، والأرقام اللي فيها فواصل أو أرقام عربية بتتقري صح. قبل أي كتابة، بتشوف الأعمدة اللي اتفهمت واللي هيتجاهل والأصناف زي ما هتتدخل.</div>';
    html += '<div class="card" style="margin-top:10px;padding:12px">' +
      '<div style="font-size:13px;font-weight:800">أسرع طريقة: الصق من Excel</div>' +
      '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:3px">حدّد الصفوف في Excel أو Google Sheets (بالعناوين أو من غيرها) واعمل نسخ، والصقهم هنا. مفيش ملفات ولا منتقي ملفات.</div>' +
      '<textarea id="impPaste" rows="4" placeholder="الصق هنا…" style="margin-top:8px;width:100%;box-sizing:border-box"></textarea>' +
      '<button class="btn btn-gold btn-block" style="margin-top:8px" data-act="readpaste">اقرا اللي لصقته</button></div>';
    html += '<button class="btn btn-ghost btn-block" style="margin-top:10px" data-act="pickimport">اختار ملف CSV من الموبايل</button>';
    html += '<div style="font-size:11px;color:var(--muted);font-weight:700;margin-top:6px;text-align:center">ملف Excel (xlsx) مش بيتقرا جوّه التطبيق — احفظه CSV الأول من Excel أو Sheets.</div>';
    html += '<div id="impPreview" style="margin-top:12px"></div>';
    html += '<input autocomplete="off" id="impFile" type="file" accept=".csv,text/csv,text/plain" style="position:fixed;left:-9999px;width:1px;height:1px;opacity:0">';
    html += '</div>';
    return html;
  }

  function bindImport() {
    var inp = document.getElementById('impFile');
    if (!inp || inp.__b) return;
    inp.__b = 1;
    inp.onchange = function () {
      var f = inp.files && inp.files[0];
      inp.value = '';
      if (!f) return;
      var isXlsx = /\.xlsx$/i.test(f.name);
      var reader = new FileReader();
      reader.onload = function () {
        P.parseImport(reader.result, isXlsx).then(function (res) {
          S.ui.impResult = res;
          drawPreview(res, f.name);
        }).catch(function () {
          document.getElementById('impPreview').innerHTML = '<div class="warn">الملف مش مقروء. لو Excel، احفظه CSV وجرّب تاني.</div>';
        });
      };
      reader.onerror = function () { P.toast('مش قادر أقرا الملف'); };
      if (isXlsx) reader.readAsArrayBuffer(f); else reader.readAsText(f);
    };
  }

  /* 112: نفس المسار للزق والملف — معاينة وعدد قبل أي كتابة */
  function importFromText(text, label) {
    var box = document.getElementById('impPreview');
    if (box) box.innerHTML = '<div class="note">بيقرا…</div>';
    var res;
    try { res = P.parseImportText(text); } catch (e) { res = null; }
    if (!res) { if (box) box.innerHTML = '<div class="warn">مش قادر أقرا اللي اتلصق.</div>'; return; }
    if (res.code === 'xlsx') { if (box) box.innerHTML = '<div class="warn">ده ملف Excel (xlsx) — التطبيق بيقرا CSV بس. افتحه في Google Sheets أو Excel واعمل «حفظ باسم CSV»، أو حدّد الصفوف واعمل نسخ والصقهم هنا.</div>'; return; }
    if (res.code === 'empty') { if (box) box.innerHTML = '<div class="warn">مفيش صفوف في اللي اتلصق.</div>'; return; }
    if (!res.items || !res.items.length) {
      var why = (res.errors || []).slice(0, 3).map(function (e) { return 'سطر ' + e.row + ': ' + esc(e.msg); }).join(' · ');
      if (box) box.innerHTML = '<div class="warn">مفيش أصناف جديدة تتضاف.' + (why ? '<div style="margin-top:6px">' + why + '</div>' : '') + '</div>';
      return;
    }
    S.ui.impResult = res;
    drawPreview(res, label);
  }
  UI.onPickedFile = function (text) {
    if (parse().name === 'import') { importFromText(text, 'الملف'); return; }
    if (!P.can('backups')) return;
    askBackupPass(text);
  };

  /* 113: الزرار اللي بيتولد بعد الرسم مش بياخد مستمع من ربط render()، فبنربطه هنا بنفسه */
  function restoreMsg(e) {
    var c = e && e.code, w = e && e.why;
    if (c === 'badpass') return 'كلمة السر غلط. بياناتك زي ما هي — جرّب كلمة السر الصح.';
    if (c === 'snapshot') return 'نسخة الأمان ما اتحفظتش، فالاسترجاع اتوقف. بياناتك زي ما هي.';
    if (c === 'partial') return 'النسخة دي ناقصة بيانات حسابية. الاسترجاع اتوقف وبياناتك زي ما هي.';
    if (c === 'busy') return 'فيه عملية تانية شغالة دلوقتي — استنى لحظة وجرّب تاني.';
    if (c === 'denied') return 'الاسترجاع للمدير بس.';
    if (c === 'broken') {
      if (w === 'notbackup') return 'الملف ده مش نسخة من تطبيق سوفت دريمز.';
      if (w === 'noproducts') return 'النسخة ناقصة الأصناف — الملف مش كامل.';
      if (w === 'oldversion') return 'النسخة دي من إصدار أقدم والتطبيق مش قادر يقراها.';
      if (w === 'row field' || w === 'field') return 'النسخة مشوهة في جزء منها — جرّب نسخة تانية.';
      return 'الملف مش مقروء. لو فيه كلمة سر، جرّب كلمة سر تانية، أو اختار ملف تاني.';
    }
    return 'الاسترجاع ما كملش. بياناتك زي ما هي.';
  }
  function runImport(btn) {
    var r2 = S.ui.impResult;
    if (!r2 || !r2.items.length) { P.toast('مفيش أصناف جاهزة'); return; }
    if (P.busy()) { P.toast('استنى الحفظ يخلص'); return; }
    btn.disabled = true; btn.textContent = 'بيستورد…';
    P.applyImport(r2.items).then(function (n) {
      btn.disabled = false;
      if (n === null) { btn.textContent = 'استورد'; return; }
      S.ui.impResult = null;
      go('#/stock'); P.toast('اتضاف ' + n + ' صنف ورصيدهم الافتتاحي.');
    }, function () {
      btn.disabled = false; btn.textContent = 'استورد';
      P.toast('الاستيراد ما كملش. الأصناف زي ما هي.');
    });
  }
  function wireImportButton(box) {
    if (!box) return;
    var ib = box.querySelector('[data-act="doimport"]');
    if (ib && !ib.__b) { ib.__b = 1; ib.addEventListener('click', function () { runImport(ib); }); }
  }

  function drawPreview(res, fname) {
    var box = document.getElementById('impPreview');
    if (!box) return;
    var cur = S.settings.currency || 'ج.م';
    var LABELS = { name: 'اسم الصنف', barcode: 'الباركود', cost: 'سعر الشراء', price: 'سعر البيع', price2: 'سعر الجملة',
      qty: 'الكمية', unit: 'الوحدة', category: 'التصنيف', minQty: 'حد التنبيه', model: 'الموديل', date: 'التاريخ',
      details: 'التفاصيل', supplier: 'المورد', phone: 'التليفون' };
    var html = '<div class="card"><div style="display:flex;justify-content:space-between;font-weight:800;font-size:13px"><span>' + esc(fname) + '</span>' +
      '<span style="color:var(--gold-deep)">' + res.items.length + ' جاهز</span></div>';
    if (res.assumed) html += '<div class="warn" style="margin-top:8px">مفيش صف عناوين — افترضت الترتيب: باركود، اسم، سعر بيع، سعر شراء، كمية. راجع الأصناف تحت قبل ما تستورد.</div>';
    var mp = res.mapping || {};
    if (mp.fields && mp.fields.length) {
      html += '<div style="margin-top:8px;font-size:11.5px;font-weight:800;color:var(--navy)">فهمت الأعمدة كده:</div>';
      html += '<div style="margin-top:4px">' + mp.fields.map(function (f) {
        return '<div style="display:flex;justify-content:space-between;font-size:11.5px;padding:2px 0"><span style="color:var(--muted);font-weight:700">' + esc(LABELS[f.field] || f.field) + '</span><b>' + esc(f.column) + '</b></div>';
      }).join('') + '</div>';
    }
    if (mp.ignored && mp.ignored.length) {
      html += '<div style="margin-top:6px;font-size:11px;color:var(--muted);font-weight:700">أعمدة هتتجاهل: ' + mp.ignored.slice(0, 8).map(function (h) { return esc(h); }).join('، ') + (mp.ignored.length > 8 ? ' و' + (mp.ignored.length - 8) + ' كمان' : '') + '</div>';
    }
    var warns = (res.errors || []).filter(function (e) { return e.warn; });
    var fails = (res.errors || []).filter(function (e) { return !e.warn; });
    if (fails.length) html += '<div class="warn">' + fails.length + ' صف مش هيتستورد: ' +
      fails.slice(0, 4).map(function (e) { return 'سطر ' + e.row + ' (' + esc(e.msg) + ')'; }).join('، ') + '</div>';
    if (warns.length) html += '<div class="note" style="margin-top:8px">' + warns.length + ' صنف من غير سعر أو تكلفة — هيتضاف، بس راجع سعره بعد كده.</div>';
    html += '</div>';
    if (res.items.length) {
      html += '<div class="list" style="padding:10px 0 0">' + res.items.slice(0, 8).map(function (it) {
        return '<div class="row-item"><div class="info"><b>' + esc(it.name) + '</b><span>' +
          (it.barcode ? esc(it.barcode) + ' • ' : '') + 'شراء ' + money(it.cost) + ' • بيع ' + money(it.price) +
          (num(it.price2) ? ' • جملة ' + money(it.price2) : '') + ' • كمية ' + it.qty +
          (it.category ? ' • ' + esc(it.category) : '') + ' • تاريخ ' + P.fmtDate(it.date) + '</span></div></div>';
      }).join('') + '</div>';
      if (res.items.length > 8) html += '<div class="foot">و ' + (res.items.length - 8) + ' صنف كمان</div>';
      html += '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="doimport">استورد ' + res.items.length + ' صنف</button>';
    }
    box.innerHTML = html;
    wireImportButton(box);
  }

  /* ---------------- backups ---------------- */
  function viewBackups() {
    if (!P.can('backups')) return topbar() + lockCard('النسخ الاحتياطية للمدير.');
    var html = head('النسخ الاحتياطية', 'نسخة تلقائية كل يوم على الموبايل');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="note">التطبيق بيحاول يعمل نسخة يومية وهو مفتوح، وبيحتفظ بآخر ٧ نسخ يومية اتعملت بالإصدار ده. النسخ القديمة ونسخ قبل الاسترجاع بتفضل موجودة. كل نسخة جديدة مقفولة بكلمة السر بتاعتك.</div>';
    html += '<div class="note" style="margin-top:8px">اللي بيطلع من الموبايل: ملف النسخة المقفول لما تبعته انت بنفسك. مفيش نسخة بتطلع لوحدها لأي مكان.</div>';
    var bs = P.backupState();
    html += '<div class="card" style="margin-top:10px;font-size:12.5px;font-weight:700">' +
      '<div style="display:flex;justify-content:space-between"><span>كلمة سر النسخ</span><b>' + (bs.hasPass ? 'محددة ✓' : 'مش محددة') + '</b></div>' +
      '<div style="display:flex;justify-content:space-between;margin-top:4px"><span>آخر نسخة</span><b>' + (bs.last ? (bs.last === bs.today ? 'النهاردة' : P.fmtDate(bs.last)) : 'ولا مرة') + '</b></div>' +
      (bs.err ? '<div style="margin-top:6px;color:#C44A3A">آخر محاولة فشلت — شوف مساحة التخزين</div>' : '') + '</div>';
    if (!P.bkPass()) {
      html += '<div class="warn" style="margin-top:10px">مفيش كلمة سر للنسخ لسه — النسخ اليومي واقف لحد ما تحددها.</div>' +
        '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-go="#/settings">حدد كلمة السر من الإعدادات</button>';
    }
    html += '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="bknew">اعمل نسخة دلوقتي</button>';
    html += '<div class="sect" style="padding:14px 0 6px">' + sectHead('آخر النسخ', '') + '</div>';
    html += '<div id="bkList"><div class="empty" style="padding:18px"><h3>بيحمّل…</h3></div></div>';
    html += '<div class="sect" style="padding:14px 0 6px">' + sectHead('نسخة كملف على الموبايل', '') + '</div>' +
      '<div class="note">الزرار بيعمل نسخة مشفّرة ويفتح شيت المشاركة: تحفظها في «الملفات» أو تبعتها لنفسك على واتساب. ضغطة واحدة، ومفيش أي حاجة بتطلع لوحدها.</div>' +
      '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="export">صدّر نسخة كملف دلوقتي</button>';
    html += '<button class="btn btn-ghost btn-block" style="margin-top:10px" data-act="import">استيراد ملف</button>';
    html += '</div>';
    return html;
  }

  function loadBackups() {
    var box = document.getElementById('bkList');
    if (!box) return;
    P.listBackups().then(function (list) {
      if (!list.length) { box.innerHTML = '<div class="empty" style="padding:16px"><h3>مفيش نسخ لسه</h3><p>أول نسخة بتتعمل لوحدها بعد ما تفتح التطبيق.</p></div>'; return; }
      box.innerHTML = list.map(function (b) {
        var d = new Date(b.at);
        return '<div class="row-item" style="margin-bottom:8px"><div class="info"><b>' + P.fmtDate(b.date) + ' — ' + P.fmtTime(b.at) + '</b>' +
          '<span>' + Math.round(b.size / 1024) + ' كيلو</span></div>' +
          '<button class="mini" data-bkshare="' + esc(b.id) + '">' + IC.print + '</button>' +
          '<button class="mini" data-bkrestore="' + esc(b.id) + '">' + IC.back + '</button></div>';
      }).join('');
      box.querySelectorAll('[data-bkshare]').forEach(function (btn) {
        btn.addEventListener('click', function () { P.shareBackup(btn.getAttribute('data-bkshare')); });
      });
      box.querySelectorAll('[data-bkrestore]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var bid = btn.getAttribute('data-bkrestore');
          P.sheet({ title: 'ترجع للنسخة دي؟', text: 'البيانات الحالية هتتبدل باللي في النسخة. اكتب كلمة سر النسخة.', input: { label: 'كلمة سر النسخة', type: 'password' }, options: [{ label: 'افتح النسخة وارجع', fn: function (val) {
            P.toast('بفتح النسخة…');
            P.restoreBackup(bid, val || '').then(function () { render(); P.toast('اترجع للنسخة'); }, function (e) { P.toast(restoreMsg(e)); })
              .catch(function (e) {
                var c = e && e.code;
                if (c === 'badpass') P.toast('كلمة السر غلط — النسخة ما اتفتحتش، وبياناتك زي ما هي');
                else if (c === 'nopass') P.toast('اكتب كلمة سر النسخة');
                else if (c === 'partial') P.toast('النسخة ناقصة بيانات حسابية. الاسترجاع اتوقف وبياناتك زي ما هي.');
                else if (c === 'snapshot') P.toast('نسخة الأمان ما اتحفظتش. الاسترجاع اتوقف.');
                else P.toast('النسخة مش مقروءة');
              });
          } }] });
        });
      });
    });
  }

  function askBackupPass(text) {
    if(P.busy()||!P.unlocked()||!P.guard('backups'))return;
    var enc=P.isEncBackup(text);
    P.sheet({title:'ترجع البيانات من الملف؟',text:'الملف هيحل محل البيانات الحالية بعد حفظ نسخة أمان. النسخ القديمة ممكن تكون ناقصة.',input:enc?{label:'كلمة سر الملف',type:'password'}:null,options:[{label:'احفظ نسخة أمان واسترجع',fn:function(val){
      (enc?P.bkDecrypt(text,val||''):Promise.resolve(text)).then(function(plain){return P.applyBackupText(plain,val||'');}).then(function(){P.toast('اتستوردت النسخة');}).catch(function(e){P.toast(restoreMsg(e));});
    }}]});
  }

  /* ---------------- reports ---------------- */

  /* ---------------- detailed reports ---------------- */
  var REPORTS = [
    ['vat', 'إقرار ضريبة القيمة المضافة', 'مخرجات المبيعات ناقص مدخلات المشتريات'],
    ['cstmt', 'كشف حساب عميل', 'فواتيره ومرتجعاته ومدفوعاته والرصيد'],
    ['balances', 'أرصدة العملاء والموردين', 'اللي ليه واللي عليه'],
    ['stockmove', 'حركة المخزون', 'داخل وخارج لكل صنف في الفترة'],
    ['slowmove', 'الأصناف بطيئة الحركة', 'اللي مش بيبيع والفلوس المحبوسة فيه'],
    ['monthcmp', 'مقارنة بالسنة اللي فاتت', 'المبيعات والمشتريات شهر بشهر مقابل نفس الشهر'],
    ['cash', 'حركة النقدية حسب الطريقة', 'كاش وفيزا وانستاباي وفودافون كاش وتحويل'],
    ['capital', 'رأس المال وحقوق الملكية', 'الأرصدة الافتتاحية والأرباح المرحلة'],
    ['discounts', 'الخصومات والمرتجعات', 'كل خصم وكل مرتجع في الفترة'],
    ['damaged', 'التالف', 'اللي باظ وقيمته'],
    ['quotes', 'عروض الأسعار', 'العروض وحالتها']
  ];

  function reportRange() {
    return { from: S.ui.from || (P.todayISO().slice(0, 4) + '-01-01'), to: S.ui.to || P.todayISO() };
  }
  function inRange(d) { var r = reportRange(); return (!r.from || d >= r.from) && d <= r.to; }
  /* قائمة على صفحات: بتبني اللي على الشاشة بس، والباقي لما يطلبه */
  function pagedRows(key, rows, build, per) {
    per = per || 40;
    var shown = Math.max(per, num(S.ui['pg' + key]) || per);
    var out = rows.slice(0, shown).map(build).join('');
    if (rows.length > shown) {
      out += '<button type="button" class="btn btn-ghost btn-block more-btn" data-more="' + esc(key) + '" data-per="' + per + '" data-shown="' + shown + '">' +
        'اعرض ' + Math.min(per, rows.length - shown) + ' كمان — فاضل ' + (rows.length - shown) + ' من ' + rows.length + '</button>';
    }
    return out;
  }
  function tbl(headers, rows, foot) {
    return '<div class="card" style="padding:0;overflow:hidden"><table style="width:100%;border-collapse:collapse;font-size:11.5px">' +
      '<tr>' + headers.map(function (h) { return '<th style="text-align:right;padding:8px 6px;border-bottom:1px solid var(--line);color:var(--muted);font-weight:800">' + esc(h) + '</th>'; }).join('') + '</tr>' +
      (rows.length ? rows.map(function (r) {
        return '<tr>' + r.map(function (c, i) {
          return '<td style="padding:7px 6px;border-bottom:1px dotted var(--line);' + (i ? 'direction:ltr;text-align:left' : '') + '">' + (typeof c === 'number' ? money(c) : esc(String(c == null ? '' : c))) + '</td>';
        }).join('') + '</tr>';
      }).join('') : '<tr><td colspan="' + headers.length + '" style="padding:18px;text-align:center;color:var(--muted)">مفيش بيانات في الفترة دي</td></tr>') +
      (foot ? '<tr>' + foot.map(function (c, i) {
        return '<td style="padding:9px 6px;font-weight:800;border-top:1px solid var(--line);' + (i ? 'direction:ltr;text-align:left' : '') + '">' + (typeof c === 'number' ? money(c) : esc(String(c == null ? '' : c))) + '</td>';
      }).join('') + '</tr>' : '') +
      '</table></div>';
  }

  function reportData(id) {
    var cur = S.settings.currency || 'ج.م';
    if (id === 'vat') {
      var out = 0, back = 0, base = 0, rbase = 0, pin = 0, pbase = 0, pret = 0, prbase = 0;
      P.liveSales().forEach(function (s2) {
        if (!inRange(s2.date)) return;
        out += num(s2.tax); base += num(s2.sub) - num(s2.disc);
      });
      P.liveReturns().forEach(function (r) {
        if (!inRange(r.date)) return;
        back += num(r.tax); rbase += num(r.sub) - num(r.disc || 0);
      });
      /* ضريبة المدخلات على المشتريات ومرتجعاتها — من غيرها الإقرار بيطلّع عليك أكتر من الحقيقة */
      (P.livePurchases ? P.livePurchases() : S.purchases).forEach(function (pu) {
        if (pu.voided || !inRange(pu.date)) return;
        var ptax = num(pu.tax), pnet = pu.net != null ? num(pu.net) : num(pu.total) - ptax;
        pin += ptax; pbase += pnet;
      });
      (S.purchaseReturns || []).forEach(function (r2) {
        if (r2.voided || !inRange(r2.date)) return;
        var rtax = num(r2.tax), rnet = r2.net != null ? num(r2.net) : num(r2.total) - rtax;
        pret += rtax; prbase += rnet;
      });
      /* ضريبة المصروفات القابلة للخصم */
      var etax = 0, ebase = 0;
      (S.expenses || []).forEach(function (ex) {
        if (!inRange(ex.date)) return;
        var tx = num(ex.tax);
        if (!tx) return;
        etax += tx; ebase += (ex.net != null ? num(ex.net) : num(ex.amount) - tx);
      });
      return {
        title: 'إقرار ضريبة القيمة المضافة',
        headers: ['البيان', 'الأساس', 'الضريبة'],
        rows: [['المبيعات (مخرجات)', base, out], ['مرتجعات المبيعات', -rbase, -back], ['المشتريات (مدخلات)', pbase, pin], ['مرتجعات المشتريات', -prbase, -pret], ['ضريبة المصروفات (مدخلات)', ebase, etax]].filter(function (r) { return r[0] !== 'ضريبة المصروفات (مدخلات)' || etax; }),
        foot: ['الصافي المستحق', base - rbase - pbase + prbase - ebase, out - back - pin + pret - etax],
        note: 'المخرجات من فواتير البيع، والمدخلات من فواتير الشراء والمصروفات اللي عليها نسبة ضريبة. ظبط النسبة قبل الحفظ.'
      };
    }
    if (id === 'monthcmp') {
      var ckind = S.ui.cmpKind === 'purch' ? 'purch' : 'sales';
      var c = P.cmpRows(ckind);
      var head0 = 'الشهر';
      var rows3 = c.rows.map(function (r) {
        return [r.label,
          money(r.cur),
          r.hasPrev ? money(r.prev) : 'مفيش بيانات',
          r.hasPrev ? (r.diff > 0 ? '+' : r.diff < 0 ? '−' : '') + money(Math.abs(r.diff)) : '—',
          r.pct == null ? '—' : (r.pct > 0 ? '+' : '') + r.pct + '%'];
      });
      return {
        title: (ckind === 'sales' ? 'المبيعات' : 'المشتريات') + ' — ' + c.year + ' مقابل ' + c.prevYear,
        headers: [head0, String(c.year), String(c.prevYear), 'الفرق', '%'],
        rows: rows3,
        foot: c.shared.n === 0
          ? ['الإجمالي', money(c.total.cur), 'مفيش بيانات', '—', '—']
          : c.complete
          ? ['الإجمالي', money(c.total.cur), money(c.total.prev),
             (c.total.diff > 0 ? '+' : c.total.diff < 0 ? '−' : '') + money(Math.abs(c.total.diff)),
             c.total.pct == null ? '—' : (c.total.pct > 0 ? '+' : '') + c.total.pct + '%']
          : ['الإجمالي — ' + c.shared.n + ' ' + (c.shared.n === 1 ? 'شهر' : 'شهور') + ' فيها مقارنة', money(c.shared.cur), money(c.shared.prev),
             (c.shared.diff > 0 ? '+' : c.shared.diff < 0 ? '−' : '') + money(Math.abs(c.shared.diff)),
             c.shared.pct == null ? '—' : (c.shared.pct > 0 ? '+' : '') + c.shared.pct + '%'],
        note: 'شهر بشهر في ' + c.year + '، مقابل نفس الشهر من ' + c.prevYear + '. ' +
          'السنة اللي فاتت فيها بيانات في ' + c.prevMonths + ' ' + (c.prevMonths === 1 ? 'شهر' : 'شهور') + '. ' +
          'السطر اللي مكتوب فيه «مفيش بيانات» معناه إن مفيش أصل نقارن بيه — النسبة بتسيبها فاضية بدل ما تطلع رقم غلط. ' +
          (c.complete ? '' : 'عشان كده الإجمالي فوق محسوب على الـ' + c.shared.n + ' اللي فيها مقارنة بس: ' +
            money(c.shared.cur) + ' مقابل ' + money(c.shared.prev) + '. إجمالي السنة كاملة: ' +
            money(c.total.cur) + ' مقابل ' + money(c.total.prev) + '، ومش مقارنة عادلة.')
      };
    }
    if (id === 'slowmove') {
      var days = num(S.ui.slowDays) || 90;
      var sm = P.slowMoving(days);
      var rows2 = sm.rows.slice(0, 80).map(function (r) {
        return [r.name,
          r.never ? 'ولا مرة' : (r.days + ' يوم'),
          (P.fmtQty ? P.fmtQty(r.qty) : String(r.qty)) + ' ' + r.unit,
          money(r.tied / 100)];
      });
      return {
        title: 'الأصناف بطيئة الحركة',
        headers: ['الصنف', 'آخر بيع', 'الكمية', 'المحبوس'],
        rows: rows2,
        foot: ['الإجمالي — ' + sm.count + ' صنف', '', '', money(sm.total)],
        note: 'الفترة: أي صنف مااتحركش من ' + P.fmtDate(sm.cutoff) + ' لحد النهاردة، ولسه في المخزن. ' +
          'الفلوس المحبوسة = الكمية × سعر الشراء، والترتيب بالفلوس مش بالعدد. ' +
          'الصنف اللي مااتبيعش ولا مرة بيتحسب من يوم ما اتضاف.' +
          (sm.rows.length > 80 ? ' الظاهر أول 80 صنف من ' + sm.rows.length + '.' : '')
      };
    }
    if (id === 'cstmt') {
      var cid = S.ui.stmtCust || ((S.customers[0] || {}).id || '');
      var c = S.customers.filter(function (x) { return x.id === cid; })[0];
      var show = S.ui.stmtShow || { inv: 1, ret: 1, pay: 1 };
      var rows2 = [], run = 0;
      if (c) {
        P.customerSales(c.id).forEach(function (s3) {
          if (!inRange(s3.date) || !show.inv) return;
          run += num(s3.total) - num(s3.paid || 0);
          rows2.push([P.fmtDate(s3.date), 'فاتورة ' + s3.no, num(s3.total), run]);
        });
        var mySales = {};
        P.customerSales(c.id).forEach(function (s4) { mySales[s4.id] = 1; });
        S.returns.forEach(function (r2) {
          var mine = r2.customerId ? r2.customerId === c.id : !!mySales[r2.saleId];
          if (r2.voided || !mine || !inRange(r2.date) || !show.ret) return;
          run -= num(r2.total);
          rows2.push([P.fmtDate(r2.date), 'مرتجع ' + (r2.no || ''), -num(r2.total), run]);
        });
        S.vouchers.forEach(function (v) {
          if (v.voided || v.kind !== 'in' || v.customerId !== c.id || !inRange(v.date) || !show.pay) return;
          run -= num(v.amount);
          rows2.push([P.fmtDate(v.date), 'مقبوضات ' + (v.no || ''), -num(v.amount), run]);
        });
        rows2.sort(function (a, b) { return String(a[0]).localeCompare(String(b[0])); });
      }
      return {
        title: 'كشف حساب — ' + (c ? c.name : 'مفيش عميل'),
        headers: ['التاريخ', 'المستند', 'المبلغ', 'الرصيد'],
        rows: rows2,
        foot: ['الرصيد الحالي', '', '', c ? P.customerOwed(c.id) : 0],
        pickCustomer: true, toggles: show, note: 'الرصيد = فواتيره الآجلة ناقص مدفوعاته ومرتجعاته.'
      };
    }
    if (id === 'balances') {
      var cust = S.customers.map(function (c2) { return [c2.name, c2.phone || '', P.customerOwed(c2.id)]; }).filter(function (r3) { return Math.abs(r3[2]) > 0.009; });
      var sup = [];
      var seenS = {};
      S.purchases.forEach(function (pu) { if (pu.supplier) seenS[pu.supplier] = 1; });
      Object.keys(seenS).forEach(function (n) { var o2 = P.supplierOwed(n); if (Math.abs(o2) > 0.009) sup.push([n, '', o2]); });
      return {
        title: 'أرصدة العملاء والموردين',
        headers: ['الاسم', 'التليفون', 'الرصيد'],
        rows: cust.concat(sup),
        foot: ['إجمالي العملاء', '', cust.reduce(function (a, r4) { return a + r4[2]; }, 0)],
        note: 'العملاء اللي عليهم فلوس فوق، والموردين اللي ليهم فلوس تحت. الأرصدة دي من الفواتير والسندات.'
      };
    }
    if (id === 'stockmove') {
      var mv = P.stockMovement(reportRange().from, reportRange().to).filter(function (m) { return m.in || m.out; });
      mv.sort(function (a, b) { return (b.in + b.out) - (a.in + a.out); });
      var top = mv.slice(0, 120);
      return {
        title: 'حركة المخزون',
        headers: ['الصنف', 'داخل', 'خارج', 'المتبقي'],
        rows: top.map(function (m) { return [m.name, P.fmtQty(m.in), P.fmtQty(m.out), P.fmtQty(m.left)]; }),
        foot: ['عدد الأصناف اللي اتحركت', mv.length, '', ''],
        note: 'الحركة من كل المستندات: بيع وشراء ومرتجع وجرد وتالف. المعروض أعلى 120 صنف حركة.'
      };
    }
    if (id === 'cash') {
      var rg = reportRange();
      var sm = P.summaryBetween(rg.from, rg.to);
      var by = sm.by || {};
      var rows5 = P.payMethods().filter(function (m2) { return by[m2.id] != null && by[m2.id] !== 0; })
        .map(function (m3) { return [m3.name + (m3.wallet ? ' — ' + m3.wallet : ''), by[m3.id]]; });
      var total = rows5.reduce(function (a, r6) { return a + r6[1]; }, 0);
      return {
        title: 'حركة النقدية حسب الطريقة',
        headers: ['الطريقة', 'الصافي'],
        rows: rows5,
        foot: ['الإجمالي', total],
        note: 'الصافي بعد المرتجعات. الآجل مش داخل هنا لأنه لسه ما اتحصلش.'
      };
    }
    if (id === 'capital') {
      var bs = P.balanceSheet(reportRange().to);
      var rows7 = (bs.equity || []).map(function (e) { return [e.name, e.amount]; });
      return {
        title: 'رأس المال وحقوق الملكية',
        headers: ['البيان', 'المبلغ'],
        rows: rows7,
        foot: ['الإجمالي', bs.totalEquity || 0],
        note: 'حقوق الملكية = رأس المال + الأرباح المرحلة. بتتحدد من الأرصدة الافتتاحية ونتائج النشاط.'
      };
    }
    if (id === 'discounts') {
      var rows8 = [];
      P.liveSales().forEach(function (s4) {
        if (!inRange(s4.date) || !num(s4.disc)) return;
        rows8.push([P.fmtDate(s4.date), 'خصم فاتورة ' + s4.no, num(s4.disc)]);
      });
      P.liveReturns().forEach(function (r7) {
        if (!inRange(r7.date)) return;
        rows8.push([P.fmtDate(r7.date), 'مرتجع ' + (r7.no || ''), num(r7.total)]);
      });
      return {
        title: 'الخصومات والمرتجعات',
        headers: ['التاريخ', 'البيان', 'المبلغ'],
        rows: rows8.slice(-200).reverse(),
        foot: ['الإجمالي', '', rows8.reduce(function (a, r8) { return a + r8[2]; }, 0)],
        note: 'ده اللي اتخصم من المبيعات: خصومات على الفواتير ومرتجعات كاملة.'
      };
    }
    if (id === 'damaged') {
      var dmg = S.ledger.filter(function (e) { return e.type === 'damage' && inRange(e.date); });
      return {
        title: 'التالف',
        headers: ['التاريخ', 'الصنف', 'الكمية', 'التكلفة'],
        rows: dmg.map(function (e) {
          var cost = Math.abs(num(e.qty)) * num(e.cost || 0);
          return [P.fmtDate(e.date), e.name || '', P.fmtQty(Math.abs(num(e.qty))), cost];
        }),
        foot: ['الإجمالي', '', dmg.reduce(function (a, e) { return a + Math.abs(num(e.qty)); }, 0), dmg.reduce(function (a, e) { return a + Math.abs(num(e.qty)) * num(e.cost || 0); }, 0)],
        note: 'التالف بيتسجل كمصروف وبيقلل المخزون. مفيش حركة بتتمسح.'
      };
    }
    /* quotes */
    var qs = S.quotes.filter(function (q) { return inRange(q.date); });
    return {
      title: 'عروض الأسعار',
      headers: ['التاريخ', 'العرض', 'العميل', 'الحالة', 'المبلغ'],
      rows: qs.map(function (q2) { return [P.fmtDate(q2.date), q2.no || '', q2.customer || '', P.quoteStatus(q2), num(q2.total)]; }),
      foot: ['الإجمالي', qs.length + ' عرض', '', '', qs.reduce(function (a, q3) { return a + num(q3.total); }, 0)],
      note: 'العرض ما بيأثرش على المخزون ولا الحسابات لحد ما يتحول لفاتورة.'
    };
  }

  function viewReport(id) {
    var meta = REPORTS.filter(function (r) { return r[0] === id; })[0] || REPORTS[0];
    id = meta[0];
    var d = reportData(id);
    var rg = reportRange();
    var html = head(meta[1], meta[2]);
    /* تقرير بطيئة الحركة بيتظبط بالفترة اللي تحت، مش بالتواريخ */
    if (id !== 'slowmove' && id !== 'monthcmp') html += '<div class="sect"><div class="grid2">' +
      '<div class="field" style="margin:0"><label>من تاريخ</label><input autocomplete="off" id="rFrom" type="date" value="' + rg.from + '"></div>' +
      '<div class="field" style="margin:0"><label>لتاريخ</label><input autocomplete="off" id="rTo" type="date" value="' + rg.to + '"></div></div></div>';
    if (id === 'monthcmp') {
      var ckind2 = S.ui.cmpKind === 'purch' ? 'purch' : 'sales';
      html += '<div class="sect"><div class="seg">' +
        '<button class="' + (ckind2 === 'sales' ? 'on' : '') + '" data-cmpkind="sales">المبيعات</button>' +
        '<button class="' + (ckind2 === 'purch' ? 'on' : '') + '" data-cmpkind="purch">المشتريات</button></div></div>';
    }
    if (id === 'slowmove') {
      var sd = num(S.ui.slowDays) || 90;
      html += '<div class="sect"><div class="seg">' +
        [[30, '30 يوم'], [60, '60 يوم'], [90, '90 يوم'], [180, '180 يوم'], [365, 'سنة']].map(function (o) {
          return '<button class="' + (sd === o[0] ? 'on' : '') + '" data-slowdays="' + o[0] + '">' + o[1] + '</button>';
        }).join('') + '</div></div>';
    }
    if (d.pickCustomer) {
      html += '<div class="sect"><div class="field" style="margin:0"><label>العميل</label><select id="stmtCust">' +
        S.customers.map(function (c3) { return '<option value="' + esc(c3.id) + '"' + (S.ui.stmtCust === c3.id ? ' selected' : '') + '>' + esc(c3.name) + '</option>'; }).join('') +
        '</select></div>' +
        '<div class="seg" style="margin-top:8px">' +
        [['inv', 'فواتير'], ['ret', 'مرتجعات'], ['pay', 'مدفوعات']].map(function (t) {
          return '<button class="' + (d.toggles[t[0]] ? 'on' : '') + '" data-stmtshow="' + t[0] + '">' + t[1] + '</button>';
        }).join('') + '</div></div>';
    }
    html += '<div class="sect">' + tbl(d.headers, d.rows, d.foot) + '</div>';
    if (d.note) html += '<div class="sect"><div class="note">' + esc(d.note) + '</div></div>';
    html += '<div class="sect" style="display:flex;gap:8px"><button class="btn btn-ghost" style="flex:1" data-act="rptprint">اطبع</button>' +
      '<button class="btn btn-ghost" style="flex:1" data-act="rptshare">شارك</button></div>';
    return html;
  }

  function reportPrintHTML(id) {
    var d = reportData(id);
    var rg = reportRange(), s2 = S.settings;
    return '<div class="print-head"><h2>' + esc(s2.shopName || 'سوفت دريمز') + '</h2><div>' + esc(d.title) + '</div>' +
      '<div>' + P.fmtDate(rg.from) + ' — ' + P.fmtDate(rg.to) + '</div></div>' +
      '<table class="print-table"><tr>' + d.headers.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join('') + '</tr>' +
      d.rows.map(function (r) { return '<tr>' + r.map(function (c) { return '<td>' + (typeof c === 'number' ? money(c) : esc(String(c == null ? '' : c))) + '</td>'; }).join('') + '</tr>'; }).join('') +
      (d.foot ? '<tr>' + d.foot.map(function (c) { return '<td><b>' + (typeof c === 'number' ? money(c) : esc(String(c == null ? '' : c))) + '</b></td>'; }).join('') + '</tr>' : '') +
      '</table><div style="text-align:center;font-size:10px;margin-top:8px">' + esc(s2.footer || '') + '</div>';
  }
  function reportText(id) {
    var d = reportData(id), rg = reportRange();
    return [d.title, P.fmtDate(rg.from) + ' — ' + P.fmtDate(rg.to)].concat(
      d.rows.slice(0, 30).map(function (r) { return r.join(' | '); })).join('\n');
  }


  /* ---------------- المساعد: أرقام من دفتره هو، من غير نت ---------------- */
  function assistantData() {
    var today = P.todayISO();
    var d30 = P.todayISO(new Date(Date.now() - 29 * 86400000));
    var d90 = P.todayISO(new Date(Date.now() - 89 * 86400000));
    var sold30 = {}, sold90 = {}, lastSale = {}, salesValue90 = 0, days = {};
    P.liveSales().forEach(function (s) {
      if (s.date < d90) return;
      days[s.date] = (days[s.date] || 0) + num(s.total);
      if (s.date >= d90) salesValue90 += num(s.total);
    });
    S.ledger.forEach(function (e) {
      if (e.type !== 'sale' || !e.productId) return;
      if (e.date < d90) return;
      var q = -num(e.qty);
      if (q <= 0) return;
      sold90[e.productId] = (sold90[e.productId] || 0) + q;
      if (e.date >= d30) sold30[e.productId] = (sold30[e.productId] || 0) + q;
      if (!lastSale[e.productId] || e.date > lastSale[e.productId]) lastSale[e.productId] = e.date;
    });
    var reorder = [], priceFault = [], noCost = [], stalled = [], capital = 0, deadCount = 0;
    S.products.forEach(function (p) {
      var q = P.qtyOf(p), cost = num(p.cost), price = num(p.price);
      var v30 = sold30[p.id] || 0, rate = v30 / 30;
      var level = num(p.minQty) || 0;
      var sells = (sold90[p.id] || 0) > 0;
      /* only suggest what actually sells, or what he set a reorder level for:
         a product that never sold and has no level is not a suggestion */
      if ((sells || level > 0) && (q <= level || (rate > 0 && q < rate * 14))) {
        var target = Math.max(Math.ceil(rate * 30), level, 1);
        var need = Math.ceil(target - q);
        if (need > 0) reorder.push({ p: p, q: q, v30: v30, rate: rate, need: need, level: level });
      } else if (!sells && level <= 0 && q <= 0) {
        deadCount++;
      }
      if (cost > 0 && price > 0 && price < cost) priceFault.push({ p: p, q: q, cost: cost, price: price, loss: (cost - price) * Math.max(q, 1) });
      if (!cost || cost <= 0) noCost.push({ p: p, q: q, price: price });
      if (q > 0 && !sold90[p.id]) {
        stalled.push({ p: p, q: q, tied: q * cost, last: lastSale[p.id] || '' });
        capital += q * cost;
      }
    });
    reorder.sort(function (a, b) { return b.rate - a.rate; });
    priceFault.sort(function (a, b) { return b.loss - a.loss; });
    stalled.sort(function (a, b) { return b.tied - a.tied; });
    noCost.sort(function (a, b) { return b.q - a.q; });
    /* forecast: last 30 days average, with the spread of the daily figures shown */
    var vals = Object.keys(days).map(function (k) { return days[k]; });
    var dayCount = Math.max(1, vals.length);
    var sum = vals.reduce(function (a, b) { return a + b; }, 0);
    var avg = sum / dayCount;
    var maxDay = vals.length ? Math.max.apply(null, vals) : 0;
    var minDay = vals.length ? Math.min.apply(null, vals) : 0;
    var forecast = { days: vals.length, avg: avg, low: avg * 0.8, high: avg * 1.2, maxDay: maxDay, minDay: minDay, total: sum };
    return { reorder: reorder, priceFault: priceFault, noCost: noCost, stalled: stalled, deadCount: deadCount,
      stalledCapital: capital, forecast: forecast, d30: d30, today: today };
  }

  function viewAssistant() {
    if (!P.can('seeCost')) return topbar() + lockCard('المساعد بيحتاج يشوف التكاليف والأرباح.');
    var cur = S.settings.currency || 'ج.م';
    var d = assistantData();
    var html = head('المساعد', 'أرقام من دفترك — من غير إنترنت');
    html += '<div class="sect"><div class="note">كل رقم هنا محسوب من فواتيرك وحركاتك إنت. مفيش تخمين ومفيش رقم من برّه، وكل اقتراح مكتوب جنبه إزاي اتوصلناله.</div></div>';

    /* 1. reorder */
    html += '<div class="sect"><div class="sect-head"><h2><i></i>اطلب تاني</h2><span style="font-size:11px;color:var(--muted);font-weight:700">' + d.reorder.length + ' صنف</span></div>';
    if (!d.reorder.length) {
      html += '<div class="card"><div style="font-size:12.5px">مفيش صنف محتاج طلب دلوقتي: كل الأصناف فوق حد الطلب أو مفيش مبيعات كفاية تحدد معدلها.</div></div>';
    } else {
      html += '<div class="card" style="padding:0">' + d.reorder.slice(0, 25).map(function (r) {
        return '<div style="padding:9px 12px;border-bottom:1px dotted var(--line)">' +
          '<div style="display:flex;justify-content:space-between;gap:8px"><b style="font-size:12.5px">' + esc(r.p.name) + '</b>' +
          '<b style="font-size:12.5px;color:var(--gold-deep);white-space:nowrap">اطلب ' + P.fmtQty(r.need) + '</b></div>' +
          '<div style="font-size:10.5px;color:var(--muted);font-weight:700;margin-top:3px">المخزون ' + P.fmtQty(r.q) +
          ' • اتباع ' + P.fmtQty(r.v30) + ' في آخر 30 يوم (معدل ' + (Math.round(r.rate * 100) / 100) + ' في اليوم)' +
          ' • الاقتراح = معدل 30 يوم من البيع + حد الطلب (' + P.fmtQty(r.level || 0) + ') ناقص الموجود</div></div>';
      }).join('') + '</div>';
      if (d.reorder.length > 25) html += '<div style="font-size:11px;color:var(--muted);font-weight:700;padding:8px 2px">معروض أعلى 25 صنف بسرعة بيع. الباقي ' + (d.reorder.length - 25) + ' صنف.</div>';
    }
    if (d.deadCount) html += '<div style="font-size:10.5px;color:var(--muted);font-weight:700;padding:8px 2px">وفيه ' + d.deadCount + ' صنف مخزونه صفر ومبيعش خالص — مش مقترح طلبه لحد ما يتباع ولو مرة.</div>';
    html += '</div>';

    /* 2. price faults */
    html += '<div class="sect"><div class="sect-head"><h2><i></i>أسعار محتاجة مراجعة</h2></div>';
    html += '<div class="card"><div style="font-size:12.5px;font-weight:800">بيتباع بأقل من تكلفته: ' + d.priceFault.length + ' صنف</div>';
    if (d.priceFault.length) {
      html += d.priceFault.slice(0, 10).map(function (f) {
        return '<div style="display:flex;justify-content:space-between;font-size:11.5px;padding:5px 0;border-bottom:1px dotted var(--line)">' +
          '<span>' + esc(f.p.name) + '</span><span style="direction:ltr;color:#C44A3A;font-weight:800">' + money(f.price) + ' / ' + money(f.cost) + '</span></div>';
      }).join('');
      html += '<div style="font-size:10.5px;color:var(--muted);font-weight:700;margin-top:6px">الرقم الأول سعر البيع والتاني التكلفة. الخسارة في القطعة = التكلفة ناقص السعر.</div>';
    }
    html += '<div style="margin-top:10px;font-size:12.5px;font-weight:800">من غير تكلفة: ' + d.noCost.length + ' صنف</div>' +
      '<div style="font-size:10.5px;color:var(--muted);font-weight:700;margin-top:3px">دي الأصناف اللي جاية من ملف MicroPOS بتكلفة 1 — سعرها مكتوب والتكلفة فاضية. لحد ما تدخل التكلفة، الربح على الأصناف دي مش دقيق.</div>' +
      '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-act="opennocost">افتح الأصناف دي في المخزون</button></div></div>';

    /* 3. stalled */
    html += '<div class="sect"><div class="sect-head"><h2><i></i>بضاعة راكدة</h2><span style="font-size:11px;color:var(--muted);font-weight:700">' + money(d.stalledCapital) + ' ' + cur + '</span></div>';
    if (!d.stalled.length) html += '<div class="card"><div style="font-size:12.5px">كل صنف عنده مخزون اتباع خلال آخر 90 يوم.</div></div>';
    else {
      html += '<div class="card" style="padding:0">' + d.stalled.slice(0, 20).map(function (x) {
        return '<div style="display:flex;justify-content:space-between;gap:8px;padding:9px 12px;border-bottom:1px dotted var(--line)">' +
          '<span style="font-size:12px">' + esc(x.p.name) + '<span style="display:block;font-size:10.5px;color:var(--muted);font-weight:700">الكمية ' + P.fmtQty(x.q) + (x.last ? ' • آخر بيع ' + P.fmtDate(x.last) : ' • مفيش بيع مسجل') + '</span></span>' +
          '<b style="font-size:12px;direction:ltr;white-space:nowrap">' + money(x.tied) + '</b></div>';
      }).join('') + '</div>';
      html += '<div style="font-size:10.5px;color:var(--muted);font-weight:700;padding:8px 2px">المبلغ جنب كل صنف = كميته × تكلفته، يعني الفلوس الواقفة فيه. الرقم فوق إجمالي كل الراكد.</div>';
    }
    html += '</div>';

    /* 4. forecast */
    var f = d.forecast;
    html += '<div class="sect"><div class="sect-head"><h2><i></i>توقع الشهر الجاي</h2></div><div class="card">';
    if (f.days < 7) {
      html += '<div style="font-size:12.5px">مش فيه تاريخ كفاية للتوقع. محتاج على الأقل 7 أيام فيها مبيعات — عندك ' + f.days + ' يوم.</div>';
    } else {
      html += '<div style="font-size:22px;font-weight:800;color:var(--navy);direction:ltr;text-align:right">' + money(f.low) + ' — ' + money(f.high) + ' ' + cur + '</div>' +
        '<div style="font-size:11px;color:var(--muted);font-weight:700;margin-top:4px">المدى ده مبني على متوسط الـ' + f.days + ' يوم اللي فيها مبيعات في آخر 30 يوم (' + money(f.avg) + ' في اليوم)، بفرق ±20%. مش وعد — تقدير من تاريخك.</div>' +
        '<div style="display:flex;justify-content:space-between;font-size:11px;color:var(--muted);font-weight:700;margin-top:8px"><span>أقوى يوم ' + money(f.maxDay) + '</span><span>أضعف يوم ' + money(f.minDay) + '</span></div>';
    }
    html += '</div></div>';
    return html;
  }

  /* تقارير: شبكة مربعات مجمّعة زي ما صاحب المحل بيفكر، كل تقرير موجود فعلاً في البرنامج */
  var REPORT_HUB = [
    ['البيع والربح', [
      ['#/income', IC.chart, 'قائمة الدخل'],
      ['#/report/discounts', IC.tag, 'الخصومات والمرتجعات'],
      ['#/report/vat', IC.ticket, 'إقرار الضريبة'],
      ['#/quotes', IC.doc, 'عروض الأسعار']
    ]],
    ['العملاء والموردين', [
      ['#/report/cstmt', HOME_ICONS.user, 'كشف حساب عميل'],
      ['#/report/balances', IC.users, 'أرصدة العملاء والموردين']
    ]],
    ['المخزون', [
      ['#/report/stockmove', IC.box, 'حركة المخزون'],
      ['#/report/slowmove', IC.clock, 'بطيئة الحركة'],
      ['#/report/monthcmp', IC.chart, 'مقارنة بالعام السابق'],
      ['#/report/damaged', IC.trash, 'التالف']
    ]],
    ['الخزينة والحسابات', [
      ['#/audit', IC.shield, 'التدقيق'],
      ['#/report/cash', IC.wallet, 'حركة النقدية'],
      ['#/ledger', IC.doc, 'دفتر اليومية'],
      ['#/trial', IC.chart, 'ميزان المراجعة'],
      ['#/report/capital', IC.shield, 'رأس المال وحقوق الملكية'],
      ['#/yearclose', IC.clock, 'الإقفال السنوي']
    ]]
  ];
  var REPORT_LEAD = {
    '#/income': 'المبيعات والمصروفات وصافي الربح للفترة',
    '#/report/cstmt': 'كل حركة على العميل ورصيده',
    '#/report/stockmove': 'داخل وخارج كل صنف في الفترة',
    '#/audit': 'كل قيد يتحسب تاني ويتقارن'
  };
  function reportHub() {
    var html = '';
    REPORT_HUB.forEach(function (g) {
      var lead = g[1][0], rest = g[1].slice(1);
      html += '<div class="sdgh"><h2>' + esc(g[0]) + '</h2><span>' + g[1].length + ' تقارير</span></div>';
      if (lead) {
        html += '<div class="sdwrap"><button type="button" class="sdlead" data-go="' + lead[0] + '">' +
          '<span class="ic">' + lead[1] + '</span>' +
          '<span class="tx"><b>' + esc(lead[2]) + '</b><i>' + esc(REPORT_LEAD[lead[0]] || 'افتح التقرير') + '</i></span>' +
          '<span class="go">›</span></button>';
        if (rest.length) {
          html += '<div class="sdchips">' + rest.map(function (t) {
            return '<button type="button" class="sdchip" data-go="' + t[0] + '">' + t[1] + '<span>' + esc(t[2]) + '</span></button>';
          }).join('') + '</div>';
        }
        html += '</div>';
      }
    });
    return html;
  }

  /* ---------- التدقيق: كل قيد يتحسب تاني ويقارن ---------- */
  function auditTabs(active){
    var t = function (k, label) {
      return '<button type="button" class="au-tab' + (active === k ? ' on' : '') + '" data-go="' + (k === 'audit' ? '#/audit' : '#/maint') + '">' + label + '</button>';
    };
    return '<div class="au-tabs">' + t('audit', 'التدقيق') + t('maint', 'الصيانة') + '</div>';
  }
  function openFixSheet(ids){
    var all = P.maintScan().findings;
    var picked = ids ? all.filter(function (f) { return ids.indexOf(f.id) >= 0; }) : all.filter(function (f) { return f.fix; });
    if (!picked.length) return;
    vSheet('<div class="fx"><h3>هصلح كذا</h3>' +
      '<ul class="fx-list">' + picked.map(function (f) {
        return '<li><b>' + esc(f.fixLabel) + '</b><span>' + esc(f.doc) + ' ' + esc(f.no) + ' — ' + esc(f.line) + '</span></li>';
      }).join('') + '</ul>' +
      '<p class="fx-note">قبل أي إصلاح بياخد نسخة احتياطية لوحده، ومفيش حاجة بتتمسح من غير ما تشوفها هنا.</p>' +
      '<button class="btn btn-gold btn-block" id="fxGo">موافق، ابدأ</button>' +
      '<button class="btn btn-ghost btn-block" id="fxNo">لأ، سيبها</button></div>');
    var no = document.getElementById('fxNo'); if (no) no.addEventListener('click', vClose);
    var goBtn = document.getElementById('fxGo');
    if (goBtn) goBtn.addEventListener('click', function () {
      goBtn.disabled = true; goBtn.textContent = 'بيصلح…';
      P.maintApply(picked.map(function (f) { return f.id; })).then(function (r) {
        vClose();
        if (r && r.needPass) { P.toast('حدد كلمة سر النسخ الاحتياطي الأول — مفيش إصلاح من غير نسخة'); go('#/settings'); return; }
        P.toast(r && r.fixed ? ('اتصلح ' + r.fixed + ' حاجة') : 'مفيش حاجة اتصلحت');
        render();
      });
    });
  }
  function viewMaint(){
    var m = P.maintScan();
    var fixable = m.findings.filter(function (f) { return f.fix; });
    var html = head('التدقيق', 'كل قيد بيتحسب تاني من المستند ويتقارن بالدفتر', true) + auditTabs('maint');
    if (!m.findings.length) {
      html += '<div class="au-ok"><span class="au-badge">' + IC.shield + '</span><b>مفيش حاجة محتاجة صيانة</b>' +
        '<span>اتفحص: ' + (S.products || []).length + ' صنف، ' + (S.sales || []).filter(function (x) { return !x.voided; }).length + ' فاتورة، ' +
        (S.returns || []).filter(function (x) { return !x.voided; }).length + ' مرتجع، ' + (S.vouchers || []).filter(function (x) { return !x.voided; }).length + ' سند، ' + (S.customers || []).length + ' عميل.</span></div>';
    } else {
      html += '<div class="au-bad"><b>' + m.findings.length + (m.findings.length === 1 ? ' حاجة محتاجة صيانة' : ' حاجات محتاجة صيانة') + '</b>' +
        '<span>' + fixable.length + ' منهم ليهم إصلاح تلقائي، والباقي محتاج قرار منك.</span></div>';
      html += '<div class="au-list">' + m.findings.map(function (f) {
        return '<div class="au-row">' +
          '<span class="au-doc"><i>' + esc(f.doc) + '</i> <b>' + esc(f.no) + '</b></span>' +
          '<span class="au-line">' + esc(f.line) + '</span>' +
          '<span class="au-what">' + esc(f.what) + '</span>' +
          '<span class="au-foot"><span class="au-nums"><i>المفروض <b dir="ltr">' + esc(String(f.expected)) + '</b></i>' +
            '<i>الموجود <b dir="ltr">' + esc(String(f.found)) + '</b></i></span>' +
          (f.fix
            ? '<button type="button" class="btn btn-gold au-fixb" data-fix="' + esc(f.id) + '">' + esc(f.fixLabel) + '</button>'
            : '<span class="au-why">' + esc(f.why || 'محتاج قرار منك') + '</span>') + '</span>' +
          '</div>';
      }).join('') + '</div>';
      if (fixable.length > 1) {
        html += '<div class="au-allwrap"><button type="button" class="btn btn-gold btn-block" id="auFixAll">أصلح الـ ' + fixable.length + ' كلهم</button>' +
          '<div class="au-hint">بياخد نسخة احتياطية الأول، وبعدها يقولك اتصلح إيه بالظبط.</div></div>';
      }
    }
    return html;
  }
  function viewAudit(){
    var a = P.auditAll();
    /* رقم بالقروش كاملة: 124.50 مش 124.5، عشان الفرق يبان */
    var auMoney = function (v) { return Number(v || 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 }); };
    var d = a.docs;
    var html = head('التدقيق', 'كل قيد بيتحسب تاني من المستند ويتقارن بالدفتر', true) + auditTabs('audit');
    var aa = (S.settings && S.settings.auditAuto) || null;
    if (aa && aa.at) {
      html += '<div class="note" style="margin:10px 14px 0">آخر فحص تلقائي: ' + P.fmtDate(aa.at) +
        (Number(aa.issues) ? ' — لقى ' + Number(aa.issues) + ' حاجة محتاجة مراجعة' : ' — كل حاجة كانت مطابقة') + '</div>';
    }
    var scanned = 'اتفحص: ' + d.sales + ' فاتورة (' + d.lines + ' بند)، ' + d.returns + ' مرتجع، ' +
      d.products + ' صنف، ' + d.journal + ' قيد يومية.';
    if (a.ok) {
      html += '<div class="au-ok"><span class="au-badge">' + IC.shield + '</span>' +
        '<b>كل حاجة مطابقة</b><span>' + esc(scanned) + '</span></div>';
    } else {
      html += '<div class="au-bad"><b>' + a.findings.length + (a.findings.length === 1 ? ' حاجة مش مطابقة' : ' حاجات مش مطابقة') + '</b>' +
        '<span>' + esc(scanned) + '</span></div>';
      html += '<div class="au-list">' + a.findings.map(function (f) {
        var sign = f.diff > 0 ? '+' : (f.diff < 0 ? '−' : '');
        return '<button type="button" class="au-row" data-go="' + esc(f.route || '#/audit') + '">' +
          '<span class="au-doc"><i>' + esc(f.doc) + '</i> <b>' + esc(f.no) + '</b></span>' +
          '<span class="au-line">' + esc(f.line) + '</span>' +
          '<span class="au-what">' + esc(f.what) + '</span>' +
          '<span class="au-nums">' +
            '<i>المفروض <b dir="ltr">' + esc(auMoney(f.expected)) + '</b></i>' +
            '<i>الموجود <b dir="ltr">' + esc(auMoney(f.found)) + '</b></i>' +
            '<i class="au-diff">الفرق <b dir="ltr">' + sign + esc(auMoney(Math.abs(f.diff))) + '</b></i>' +
          '</span></button>';
      }).join('') + '</div>';
    }
    html += '<div class="au-checks"><div class="au-ch-h">اللي اتفحص</div>' + a.checks.map(function (c) {
      return '<div class="au-ch"><span>' + esc(c.name) + '</span><b>' + c.n + ' ' + esc(c.unit || '') + '</b></div>';
    }).join('') + '</div>';
    return html;
  }
  function viewReports() {
    if (!P.can('reports')) return topbar() + lockCard('التقارير فيها أرباح وتكاليف.');
    var cur = S.settings.currency || 'ج.م';
    var from = S.ui.from || P.todayISO();
    var to = S.ui.to || P.todayISO();
    var t = P.summaryBetween(from, to);
    var mv = P.stockMovement(from, to);
    var html = topbar();
    html += '<div class="sect"><div class="sect-head"><h2><i></i>تقارير</h2></div>' +
      '<div class="grid2"><div class="field" style="margin:0"><label>من تاريخ</label><input autocomplete="off" id="rFrom" type="date" value="' + from + '"></div>' +
      '<div class="field" style="margin:0"><label>لتاريخ</label><input autocomplete="off" id="rTo" type="date" value="' + to + '"></div></div>' +
      '<div class="seg" style="margin-top:8px"><button data-rquick="today">النهاردة</button><button data-rquick="week">7 أيام</button><button data-rquick="month">30 يوم</button></div></div>';
    /* نفس الأرقام، بس في سطر واحد هادي بدل سبع كروت */
    html += '<div class="qsum">صافي المبيعات <b>' + money(t.netSales != null ? t.netSales : t.sales) + '</b>' +
      ' · ' + t.count + ' فاتورة · ربح <b>' + money(t.net) + '</b>' +
      ' · مصاريف ' + money(t.expenses) + '</div>';
    html += reportHub();
    /* monthly target */
    var mt = P.monthTargetInfo();
    html += '<div class="sect"><div class="card">' +
      '<div style="display:flex;justify-content:space-between;align-items:center"><b style="font-size:13px">هدف الشهر ' + mt.monthLabel + '</b>' +
      '<span style="font-size:11px;color:var(--muted);font-weight:700">فاضل ' + mt.daysLeft + ' يوم</span></div>';
    if (!mt.target) {
      html += '<div class="field" style="margin-top:8px"><label>حدد هدف الشهر (' + cur + ')</label><input autocomplete="off" id="mTarget" type="text" inputmode="decimal" placeholder="مثال: 100000"></div>' +
        '<button class="btn btn-ghost btn-block" data-act="savetarget">حفظ الهدف</button>';
    } else {
      var w = Math.max(0, Math.min(100, mt.pct));
      html += '<div style="margin-top:8px;height:10px;border-radius:6px;background:rgba(11,32,56,.08);overflow:hidden"><div style="height:100%;width:' + w + '%;background:linear-gradient(90deg,var(--gold-deep),var(--gold))"></div></div>';
      html += '<div style="display:flex;justify-content:space-between;margin-top:6px;font-size:12px;font-weight:800"><span>صافي مبيعات ' + money(mt.sales) + ' من ' + money(mt.target) + ' ' + cur + '</span><span style="color:var(--gold-deep)">' + mt.pct + '%</span></div>';
      if (num(mt.discounts)) html += '<div style="font-size:11px;color:var(--muted);font-weight:700;margin-top:2px">إجمالي قبل الخصم ' + money(mt.grossSales) + ' — خصومات ومرتجعات ' + money(mt.discounts) + '</div>';
      html += '<div style="display:flex;justify-content:space-between;font-size:12px;color:var(--muted);font-weight:700;margin-top:6px"><span>الباقي ' + money(mt.left) + ' ' + cur + '</span><span>محتاج ' + money(mt.perDay) + ' في اليوم</span></div>';
      html += '<div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--muted);font-weight:700;margin-top:4px"><span>متوسطك اليومي لحد دلوقتي ' + money(mt.avgSoFar) + '</span><span>' + mt.count + ' فاتورة</span></div>';
      html += '<div style="margin-top:10px;border-top:1px dotted var(--line);padding-top:6px">' +
        '<div style="display:flex;justify-content:space-between;font-size:11.5px;font-weight:700;padding:3px 0"><span style="color:var(--muted)">إجمالي المبيعات</span><b>' + money(mt.sales) + ' ' + cur + '</b></div>' +
        '<div style="display:flex;justify-content:space-between;font-size:11.5px;font-weight:700;padding:3px 0"><span style="color:var(--muted)">إجمالي المحصّل (نقدي + إلكتروني)</span><b>' + money(mt.collected) + ' ' + cur + '</b></div>' +
        '<div style="display:flex;justify-content:space-between;font-size:11.5px;font-weight:700;padding:3px 0"><span style="color:var(--muted)">آجل على العملاء</span><b>' + money(mt.credit) + ' ' + cur + '</b></div></div>';
      html += '<div style="display:flex;gap:8px;margin-top:8px"><button class="btn btn-ghost" style="flex:1;padding:9px" data-act="edittarget">تعديل الهدف</button></div>';
    }
    html += '</div></div>';
    if (S.ui.edittarget) {
      html += '<div class="sect"><div class="card"><div class="field" style="margin:0"><label>هدف الشهر (' + cur + ')</label><input autocomplete="off" id="mTarget" type="text" inputmode="decimal" dir="ltr" value="' + (mt.target || '') + '"></div>' +
        '<button class="btn btn-gold btn-block" style="margin-top:8px" data-act="savetarget">حفظ</button></div></div>';
    }

    /* daily table with comparison */
    var dt = P.dailyTable(from, to);
    var cmpMode = S.ui.cmp || '';
    var cr = cmpMode ? P.compareRange(from, to, cmpMode) : null;
    var ct = cr ? P.summaryBetween(cr.from, cr.to) : null;
    function delta(a, b) {
      if (!b) return a > 0 ? 'جديد' : '—';
      var d2 = Math.round((a - b) / Math.abs(b) * 1000) / 10;
      return (d2 > 0 ? '+' : '') + d2 + '%';
    }
    var pFrom = P.fmtDate(from), pTo = P.fmtDate(to);
    html += '<div class="sect">' + sectHead('جدول يومي', '') +
      '<div class="period-line">الفترة: ' + (pFrom === pTo ? pFrom : 'من ' + pFrom + ' إلى ' + pTo) + '</div>' +
      '<div class="seg" style="margin-top:8px;gap:5px"><button style="padding:8px 10px" class="' + (cmpMode === '' ? 'on' : '') + '" data-cmp="">من غير مقارنة</button>' +
      '<button style="padding:8px 10px" class="' + (cmpMode === 'prev' ? 'on' : '') + '" data-cmp="prev">مقارنة بالفترة اللي قبلها</button>' +
      '<button style="padding:8px 10px" class="' + (cmpMode === 'lastmonth' ? 'on' : '') + '" data-cmp="lastmonth">مقارنة بالشهر اللي فات</button></div>';
    if (ct) {
      html += '<div class="card" style="margin-top:8px"><div style="font-size:11.5px;color:var(--muted);font-weight:700">' + esc(cr.label) + ' (' + P.fmtDate(cr.from) + ' — ' + P.fmtDate(cr.to) + ')</div>' +
        '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px">' +
        '<div><div style="font-size:10.5px;color:var(--muted);font-weight:700">المبيعات</div><b style="font-size:13px">' + money(ct.sales) + '</b><div style="font-size:11px;font-weight:800;color:' + (t.sales >= ct.sales ? '#2E9E63' : '#C44A3A') + '">' + delta(t.sales, ct.sales) + '</div></div>' +
        '<div><div style="font-size:10.5px;color:var(--muted);font-weight:700">المشتريات</div><b style="font-size:13px">' + money(ct.purchases) + '</b><div style="font-size:11px;font-weight:800;color:var(--muted)">' + delta(t.purchases, ct.purchases) + '</div></div>' +
        '<div><div style="font-size:10.5px;color:var(--muted);font-weight:700">المصاريف</div><b style="font-size:13px">' + money(ct.expenses) + '</b><div style="font-size:11px;font-weight:800;color:var(--muted)">' + delta(t.expenses, ct.expenses) + '</div></div>' +
        '<div><div style="font-size:10.5px;color:var(--muted);font-weight:700">الربح</div><b style="font-size:13px">' + money(ct.net) + '</b><div style="font-size:11px;font-weight:800;color:' + (t.net >= ct.net ? '#2E9E63' : '#C44A3A') + '">' + delta(t.net, ct.net) + '</div></div>' +
        '</div></div>';
    }
    if (!dt.rows.length) html += '<div class="empty" style="padding:14px"><h3>مفيش بيع أو شراء أو مصروف في الفترة دي</h3><p>الأرصدة اللي تحت هي رصيد المخزون دلوقتي، مش حركة الفترة.</p></div>';
    else {
      html += '<div class="card" style="margin-top:8px;padding:0 12px">' + dt.rows.slice().reverse().map(function (r) {
        return '<div style="padding:8px 0;border-bottom:1px dotted var(--line)">' +
          '<div style="display:flex;justify-content:space-between;align-items:center"><b style="font-size:12.5px">' + P.fmtDate(r.date) + '</b>' +
          '<b style="font-size:12.5px;color:' + (r.profit >= 0 ? 'var(--navy)' : '#C44A3A') + '">' + money(r.profit) + ' ' + cur + '</b></div>' +
          '<div style="display:flex;justify-content:space-between;font-size:11px;color:var(--muted);font-weight:700;margin-top:2px">' +
          '<span>بيع ' + money(r.sales) + '</span>' + (num(r.discounts) ? '<span>خصم ' + money(r.discounts) + '</span>' : '') + '<span>شراء ' + money(r.purchases) + '</span><span>مصروف ' + money(r.expenses) + '</span><span>' + r.count + ' فاتورة</span></div>' +
          '</div>';
      }).join('') +
        '<div style="display:flex;justify-content:space-between;padding:10px 0 12px;font-weight:800;font-size:13px"><span>الإجمالي</span><b style="color:' + (dt.total.profit >= 0 ? 'var(--navy)' : '#C44A3A') + '">' + money(dt.total.profit) + ' ' + cur + '</b></div>' +
        '<div style="display:flex;justify-content:space-between;font-size:11px;color:var(--muted);font-weight:700;padding-bottom:10px">' +
        '<span>بيع ' + money(dt.total.sales) + '</span>' + (num(dt.total.discounts) ? '<span>خصم ' + money(dt.total.discounts) + '</span>' : '') + '<span>شراء ' + money(dt.total.purchases) + '</span><span>مصروف ' + money(dt.total.expenses) + '</span><span>' + dt.total.count + ' فاتورة</span></div>' +
        '</div>';
    }
    html += '</div>';

    html += '<div class="sect">' + sectHead('أرصدة المخزون', '<span style="font-size:11px;color:var(--muted);font-weight:700">داخل وخارج الفترة، والرصيد الحالي</span>') + '</div>';
    html += '<div class="list">' + pagedRows('mv', mv, function (m) {
      return '<div class="row-item"><div class="info"><b>' + esc(m.name) + '</b><span>داخل ' + m.in + ' • خارج ' + m.out + ' • الرصيد ' + m.left + ' ' + esc(m.unit) + '</span></div></div>';
    }, 40) + '</div>';
    var an = P.productAnalysis(from, to);
    if (an.sold.length || an.dead.length) {
      html += '<div class="sect">' + sectHead('الأكثر مبيعًا', '') + '</div><div class="list">' +
        an.sold.slice(0, 8).map(function (m) {
          return '<div class="row-item"><div class="info"><b>' + esc(m.name) + '</b><span>اتباع ' + m.qty + ' • قيمة ' + money(m.value) + ' • ربح ' + money(m.profit) + '</span></div><div class="amt">' + m.qty + '</div></div>';
        }).join('') + '</div>';
      if (an.dead.length) {
        html += '<div class="sect">' + sectHead('مخزون راكد', '<span style="font-size:11px;color:var(--muted);font-weight:700">ماباعش في الفترة</span>') + '</div><div class="list">' +
          an.dead.slice(0, 8).map(function (m) {
            return '<div class="row-item"><div class="info"><b>' + esc(m.name) + '</b><span>فاضل ' + m.left + ' • رأس مال ' + money(m.left * m.cost) + '</span></div><div class="amt" style="color:#C44A3A">' + m.left + '</div></div>';
          }).join('') + '</div>';
      }
    }
    var recent = S.ledger.filter(function (e) { return P.between(e.date, from, to); }).slice(-8).reverse();
    if (recent.length) {
      html += '<div class="sect">' + sectHead('آخر الحركات بالوقت', '') + '</div><div class="list">' + recent.map(function (e) {
        var names2 = { sale: 'بيع', purchase: 'شراء', expense: 'مصروف', return: 'مرتجع', adjust: 'تسوية' };
        return '<div class="row-item"><div class="info"><b>' + (names2[e.type] || e.type) + ' • ' + esc(e.name || e.ref || '') + '</b>' +
          '<span>' + P.fmtDate(e.date) + ' ' + P.fmtTime(e.ts) + (e.qty ? ' • كمية ' + e.qty : '') + (e.ref ? ' • ' + esc(e.ref) : '') + '</span></div>' +
          '<div class="amt">' + (e.amount ? money(Math.abs(e.amount)) : '') + '</div></div>';
      }).join('') + '</div>';
    }
    html += '<div style="display:flex;gap:8px;padding:12px 16px 0"><button class="btn btn-ghost" style="flex:1" data-act="reportshare">مشاركة</button>' +
      '<button class="btn btn-ghost" style="flex:1" data-act="reportexport">تصدير</button></div>';
    html += '<div style="padding:10px 16px 26px"><button class="btn btn-gold btn-block" data-act="reportprint">' + IC.print + ' طباعة التقرير</button></div>';
    return html;
  }

  function reportText() {
    var from = S.ui.from || P.todayISO(), to = S.ui.to || P.todayISO();
    var t = P.summaryBetween(from, to), cur = S.settings.currency || 'ج.م';
    var mv = P.stockMovement(from, to);
    var L = ['تقرير ' + (S.settings.shopName || '') + ' من ' + P.fmtDate(from) + ' لـ ' + P.fmtDate(to), ''];
    L.push('المبيعات: ' + money(t.sales) + ' ' + cur);
    L.push('المشتريات: ' + money(t.purchases) + ' ' + cur);
    L.push('المصاريف: ' + money(t.expenses) + ' ' + cur);
    L.push('المرتجعات: ' + money(t.returns) + ' ' + cur);
    L.push('صافي الربح: ' + money(t.net) + ' ' + cur);
    L.push('عدد الفواتير: ' + t.count);
    L.push('');
    L.push('حركة المخزون:');
    mv.forEach(function (m) { L.push('• ' + m.name + ': داخل ' + m.in + ' / خارج ' + m.out + ' / فاضل ' + m.left); });
    return L.join('\n');
  }
  function reportHTML() {
    var from = S.ui.from || P.todayISO(), to = S.ui.to || P.todayISO();
    var t = P.summaryBetween(from, to), cur = S.settings.currency || 'ج.م';
    var mv = P.stockMovement(from, to);
    return '<div class="print-a4"><div class="print-head"><h2>' + esc(S.settings.shopName || '') + '</h2>' +
      '<div>تقرير من ' + P.fmtDate(from) + ' لـ ' + P.fmtDate(to) + '</div></div>' +
      '<table class="print-table"><tbody>' +
      '<tr><td>المبيعات</td><td>' + money(t.sales) + ' ' + cur + '</td></tr>' +
      '<tr><td>المشتريات</td><td>' + money(t.purchases) + ' ' + cur + '</td></tr>' +
      '<tr><td>المصاريف</td><td>' + money(t.expenses) + ' ' + cur + '</td></tr>' +
      '<tr><td>المرتجعات</td><td>' + money(t.returns) + ' ' + cur + '</td></tr>' +
      '<tr><td>صافي الربح</td><td>' + money(t.net) + ' ' + cur + '</td></tr>' +
      '</tbody></table>' +
      '<table class="print-table" style="margin-top:8px"><thead><tr><th>الصنف</th><th>داخل</th><th>خارج</th><th>فاضل</th></tr></thead><tbody>' +
      mv.map(function (m) { return '<tr><td>' + esc(m.name) + '</td><td>' + m.in + '</td><td>' + m.out + '</td><td>' + m.left + '</td></tr>'; }).join('') +
      '</tbody></table></div>';
  }

  /* ---------------- more / settings / printers ---------------- */
  function lockCard(what) {
    return '<div class="empty" style="padding:26px 18px"><h3>الشاشة دي للمدير</h3>' +
      '<p>' + esc(what || 'الإجراء ده محتاج صلاحية مدير.') + '</p>' +
      '<button class="btn btn-gold" data-go="#/login">دخول المدير</button></div>';
  }

  function viewLogin(locked) {
    var pinOn = P.hasPin ? P.hasPin() : false;
    var needPin = !pinOn && S.settings && S.settings.requireAppLock === true;
    var html = pinOn ? head('فتح البرنامج', 'برقم المالك من غير نت، أو بحساب المدير بالنت')
               : needPin ? head('افتح البرنامج', 'مفيش رقم سري على الجهاز ده — حدده دلوقتي، أو ادخل بحساب المدير')
               : head('دخول المدير', 'بيانات المدير بتتأكد من السيرفر مش من التطبيق');
    html += '<div style="padding:14px 16px 30px">';
    if (!locked && P.isManager()) {
      var ss = P.S.session || {};
      html += '<div class="card"><div style="font-size:14px;font-weight:800">' + (ss.local ? 'إنت داخل برقم المالك' : 'إنت داخل كمدير') + '</div>' +
        '<div style="font-size:12px;color:var(--muted);margin-top:4px">' + esc(ss.email || ss.name || '') + '</div>' +
        (ss.local
          ? '<div style="font-size:12px;color:var(--muted);margin-top:2px">دخول محلي على الجهاز، مابيتحققش من السيرفر. المزامنة لوحدها محتاجة دخول المدير بالإيميل.</div>'
          : '<div style="font-size:12px;color:var(--muted);margin-top:2px">الجلسة فاضل فيها ' + P.managerLeftDays() + ' يوم، وبعدها بتحتاج نت مرة واحدة.</div>') + '</div>';
      html += '<button class="btn btn-ghost btn-block" style="margin-top:12px" data-act="signout">اخرج من وضع المدير</button>';
    } else {
      if (pinOn) {
        var pw = P.pinWait ? P.pinWait() : 0;
        if (pw > 0) {
          html += '<div class="card" style="border-color:#C44A3A"><b style="color:#8E3327">محاولات كتير غلط</b><div style="font-size:12.5px;margin-top:4px">استنى ' + pw + ' دقيقة وجرب تاني. الرقم بيطول قفله كل مرة.</div></div>';
        } else {
          html += '<div class="card"><div style="font-size:14px;font-weight:800">فتح برقم المالك</div>' +
            '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:3px">بيتأكد على الجهاز — مش محتاج نت.</div>' +
            '<div class="field" style="margin-top:8px"><label>الرقم السري</label><input id="oPin" type="password" inputmode="numeric" autocomplete="off" maxlength="8" placeholder="••••"></div>' +
            '<button class="btn btn-gold btn-block" data-act="dologinpin">فتح</button>' +
            '<div id="oPinMsg" style="font-size:12px;color:#8E3327;font-weight:700;margin-top:8px;text-align:center"></div></div>' +
            '<div class="sect" style="padding:14px 0 2px">' + sectHead('أو بحساب المدير', 'بالإيميل — محتاج نت') + '</div>';
        }
      }
      if (needPin) {
        html += '<div class="card" style="margin-top:12px"><div style="font-size:14px;font-weight:800">حدد رقم سري للمالك</div>' +
          '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:3px">البرنامج مقفول ومفيش رقم على الجهاز ده — النسخة الاحتياطية مش بتشيل الرقم. حدده دلوقتي وافتح بيه من غير نت.</div>' +
          '<div class="field" style="margin-top:8px"><label>رقم سري (٤ لـ٨ أرقام)</label><input id="pinNew" type="password" inputmode="numeric" autocomplete="off" maxlength="8" placeholder="••••"></div>' +
          '<div class="field"><label>تأكيد الرقم</label><input id="pinNew2" type="password" inputmode="numeric" autocomplete="off" maxlength="8" placeholder="••••"></div>' +
          '<button class="btn btn-gold btn-block" data-act="setpinopen">حدد وافتح</button>' +
          '<div id="setPinMsg" style="font-size:12px;color:#8E3327;font-weight:700;margin-top:8px;text-align:center"></div></div>';
      }
      html += '<div class="note">الموظف بيبيع ويرجّع ويطبع ويقبض. الأرباح والأسعار والحذف والإقفال السنوي للمدير بس. دخول المدير بالإيميل محتاج نت. الموظف اللي ليه حساب على الجهاز يقدر يدخل من غير نت.</div>';
      var lf = window.SDAuth ? window.SDAuth.lockedFor() : 0;
      if (lf > 0) html += '<div class="card" style="margin-top:12px;border-color:#C44A3A"><b style="color:#8E3327">محاولات كتير غلط</b><div style="font-size:12.5px;margin-top:4px">استنى ' + lf + ' دقيقة وجرب تاني.</div></div>';
      else {
        html += '<div class="field" style="margin-top:12px"><label>إيميل المدير</label><input id="aEmail" type="email" inputmode="email" autocomplete="username" placeholder="name@example.com"></div>';
        html += '<div class="field"><label>كلمة السر</label><input id="aPass" type="password" autocomplete="current-password" placeholder="••••••••"></div>';
        html += '<button class="btn btn-gold btn-block" data-act="dologin">دخول</button>';
        html += '<div id="aMsg" style="font-size:12px;color:#8E3327;font-weight:700;margin-top:8px;text-align:center"></div>';
      }
    }
    var cu = P.currentUser();
    html += '<div class="sect" style="padding:16px 0 4px">' + sectHead('دخول موظف', '') + '</div>';
    if (cu && !locked) {
      html += '<div class="card"><div style="font-size:13px;font-weight:800">' + esc(cu.name) + ' داخل</div>' +
        '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:2px">' + esc(P.ROLE_LABELS[P.role()] || P.role()) + '</div></div>' +
        '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-act="signoutuser">اخرج من الحساب</button>';
    } else if (S.users.length) {
      html += '<div class="card"><div class="field" style="margin:0"><label>اسم المستخدم</label><input autocomplete="off" id="suName" list="userList" placeholder="اسمك"><datalist id="userList">' +
        S.users.filter(function (u) { return u.active !== false; }).map(function (u) { return '<option value="' + esc(u.name) + '">'; }).join('') + '</datalist></div>' +
        '<div class="field" style="margin-top:6px"><label>كلمة السر</label><input id="suPass" type="password" autocomplete="current-password"></div>' +
        '<button class="btn btn-gold btn-block" style="margin-top:8px" data-act="signinuser">دخول</button>' +
        '<div id="suMsg" style="font-size:12px;color:#8E3327;font-weight:700;margin-top:6px;text-align:center"></div></div>';
    } else {
      html += '<div class="note">مفيش مستخدمين مضافين. ضيفهم من «المستخدمين» وكل واحد يدخل بحسابه.</div>';
    }
    html += '<div class="foot">البيع مفتوح من غير دخول لو قفل البداية مش متفعّل. الإدارة بتحتاج دخول.</div>';
    html += '</div>';
    return html;
  }

  function viewUsers() {
    if (!P.can('users')) return topbar() + lockCard('إدارة المستخدمين للمدير.');
    var html = head('المستخدمين', 'كل واحد بحسابه وصلاحياته');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="note">كل مستخدم بيدخل باسمه وكلمة سر خاصة بيه، والكلمة متخزنة مشفرة على الجهاز مش نص. كل فاتورة وسند ومرتجع بيتسجل باسم اللي عمله.</div>';
    html += '<div class="card" style="margin-top:10px"><div style="font-size:12.5px;font-weight:800;margin-bottom:6px">مستخدم جديد</div>' +
      '<div class="field" style="margin:0"><label>الاسم</label><input autocomplete="off" id="uName" placeholder="اسم المستخدم"></div>' +
      '<div class="field" style="margin-top:6px"><label>الدور</label><select id="uRole">' +
      ['cashier', 'accountant', 'custom'].map(function (r) { return '<option value="' + r + '">' + P.ROLE_LABELS[r] + '</option>'; }).join('') +
      '</select></div>' +
      '<div class="field" style="margin-top:6px"><label>كلمة السر</label><input id="uPass" type="password" autocomplete="new-password" placeholder="4 حروف على الأقل"></div>' +
      '<div class="field" style="margin-top:6px"><label>تأكيد كلمة السر</label><input id="uPass2" type="password" autocomplete="new-password"></div>' +
      '<div id="uPerms" style="display:none;margin-top:8px"><div style="font-size:11.5px;font-weight:800;color:var(--navy);margin-bottom:4px">الصلاحيات</div>' +
      '<div style="display:grid;grid-template-columns:1fr 1fr;gap:4px">' +
      P.ALL_ACTIONS.map(function (a) { return '<label style="font-size:11px;font-weight:700;display:flex;gap:6px;align-items:center"><input autocomplete="off" type="checkbox" class="uPerm" value="' + a + '"> ' + esc(P.ACTION_LABELS[a] || a) + '</label>'; }).join('') +
      '</div></div>' +
      '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="saveuser">أضف المستخدم</button></div>';
    if (!S.users.length) html += '<div class="empty" style="padding:16px"><h3>مفيش مستخدمين لسه</h3><p>ضيف الموظفين والمحاسبين، وكل واحد يدخل بحسابه.</p></div>';
    else html += S.users.map(function (u) {
      return '<div class="card" style="margin-top:10px"><div style="display:flex;justify-content:space-between;align-items:center">' +
        '<div><b style="font-size:13.5px">' + esc(u.name) + '</b><span style="font-size:11px;color:var(--muted);font-weight:700"> — ' + esc(u.role==='manager'?'موظف (الإدارة من حساب المالك)':(P.ROLE_LABELS[u.role] || u.role)) + '</span></div>' +
        '<button class="mini' + (u.active === false ? '' : ' red') + '" style="width:auto;padding:0 10px;font-size:11px" data-utoggle="' + esc(u.id) + '">' + (u.active === false ? 'تشغيل' : 'إيقاف') + '</button></div>' +
        '<div style="font-size:11px;color:var(--muted);font-weight:700;margin-top:4px">' + (u.role === 'custom' ? (u.perms || []).length + ' صلاحية مخصصة' : 'صلاحيات الدور') + (u.active === false ? ' • موقوف' : '') + '</div>' +
        '<div style="display:flex;gap:6px;margin-top:8px"><input autocomplete="off" id="up_' + esc(u.id) + '" type="password" placeholder="كلمة سر جديدة" style="flex:1;padding:8px;border-radius:10px;border:1px solid var(--line)">' +
        '<button class="mini" style="width:auto;padding:0 10px" data-upass="' + esc(u.id) + '">تغيير</button>' +
        '<button class="mini red" data-udel="' + esc(u.id) + '">' + IC.trash + '</button></div></div>';
    }).join('');
    html += '</div>';
    return html;
  }

  function viewEmployees() {
    var cur = S.settings.currency || 'ج.م';
    var html = head('الموظفين', 'ملف كل موظف وراتبه والسلف');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="card"><div style="font-size:12.5px;font-weight:800;margin-bottom:6px">موظف جديد</div>' +
      '<div class="field" style="margin:0"><label>الاسم</label><input autocomplete="off" id="empName" placeholder="اسم الموظف"></div>' +
      '<div class="grid2" style="margin-top:6px"><div class="field" style="margin:0"><label>التليفون</label><input autocomplete="off" id="empPhone" inputmode="tel" placeholder="01xxxxxxxxx"></div>' +
      '<div class="field" style="margin:0"><label>الوظيفة</label><input autocomplete="off" id="empRole" placeholder="مبيعات / مخزن"></div></div>' +
      '<div class="grid2" style="margin-top:6px"><div class="field" style="margin:0"><label>الراتب الشهري (' + cur + ')</label><input autocomplete="off" id="empSalary" type="text" inputmode="decimal" dir="ltr" placeholder="0"></div>' +
      '<div class="field" style="margin:0"><label>تاريخ التعيين</label><input autocomplete="off" id="empHire" type="date" value="' + P.todayISO() + '"></div></div>' +
      '<button class="btn btn-gold btn-block" style="margin-top:8px" data-act="saveemp">أضف الموظف</button></div>';
    if (!S.employees.length) html += '<div class="empty" style="padding:16px"><h3>مفيش موظفين لسه</h3><p>ضيف الموظفين ورواتبهم، وبعدها اعمل مسير الرواتب الشهري.</p></div>';
    else html += S.employees.map(function (e) {
      var adv = P.advanceBalance(e.id);
      return '<div class="card" style="margin-top:10px"><div style="display:flex;justify-content:space-between;align-items:center">' +
        '<div><b style="font-size:13.5px">' + esc(e.name) + '</b>' + (e.role ? '<span style="font-size:11px;color:var(--muted);font-weight:700"> — ' + esc(e.role) + '</span>' : '') + '</div>' +
        '<b style="font-size:13px;color:var(--navy)">' + money(e.salary) + ' ' + cur + '</b></div>' +
        '<div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--muted);font-weight:700;margin-top:4px">' +
        '<span>' + esc(e.phone || 'بدون تليفون') + ' • اتعين ' + P.fmtDate(e.hireDate) + '</span>' +
        '<span>سلف قائمة: ' + money(adv) + '</span></div>' +
        '<div style="display:flex;gap:6px;margin-top:8px"><input autocomplete="off" id="adv_' + esc(e.id) + '" type="text" inputmode="decimal" placeholder="سلفة جديدة" style="flex:1;padding:8px;border-radius:10px;border:1px solid var(--line)">' +
        '<button class="mini" style="width:auto;padding:0 12px" data-adv="' + esc(e.id) + '">صرف سلفة</button></div></div>';
    }).join('');
    html += '</div>';
    return html;
  }

  function viewPayroll() {
    var cur = S.settings.currency || 'ج.م';
    var month = S.ui.payMonth || P.todayISO().slice(0, 7);
    var draft = P.payrollDraft(month);
    var posted = P.payrollLinesFor(month);
    var html = head('مسير الرواتب', 'راتب الشهر مع الغياب والخصومات والسلف');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="field"><label>الشهر</label><input autocomplete="off" id="payMonth" type="month" value="' + esc(month) + '"></div>';
    var openDraft = draft.filter(function (d) { return !d.done; });
    if (!S.employees.length) {
      html += '<div class="empty" style="padding:16px"><h3>مفيش موظفين</h3><p>ضيف الموظفين الأول.</p><button class="btn btn-gold" data-go="#/employees">الموظفين</button></div>';
    } else if (!openDraft.length) {
      html += '<div class="note">كل الموظفين اتعملهم مسير الشهر ده. المسير المعتمد تحت.</div>';
    } else {
      html += '<div class="card" style="margin-top:10px;padding:0 12px">' + openDraft.map(function (d) {
        return '<div style="padding:10px 0;border-bottom:1px dotted var(--line)" data-prow="' + esc(d.employeeId) + '">' +
          '<div style="display:flex;justify-content:space-between"><b style="font-size:12.5px">' + esc(d.name) + '</b><b style="font-size:12.5px;color:var(--navy)" class="payNet">' + money(d.base) + ' ' + cur + '</b></div>' +
          '<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:6px;margin-top:6px">' +
          '<input autocomplete="off" class="payAbs" data-e="' + esc(d.employeeId) + '" type="text" inputmode="decimal" placeholder="غياب أيام">' +
          '<input autocomplete="off" class="payDed" data-e="' + esc(d.employeeId) + '" type="text" inputmode="decimal" placeholder="خصم">' +
          '<input autocomplete="off" class="payAdv" data-e="' + esc(d.employeeId) + '" type="text" inputmode="decimal" placeholder="سلفة تُخصم">' +
          '</div>' +
          '<div style="font-size:10.5px;color:var(--muted);font-weight:700;margin-top:4px">أساسي ' + money(d.base) + ' • يومية ' + money(d.perDay) + ' • سلف متاحة ' + money(d.advanceBalance) + '</div>' +
          '</div>';
      }).join('') + '</div>';
      html += '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="runpayroll">اعتمد مسير ' + esc(month) + '</button>';
      html += '<div class="foot">الراتب بيتسجل مصروف على الشهر، والسلفة بتتخصم من رصيد السلف، واللي مش مدفوع بيتسجل مستحق.</div>';
    }
    if (posted.length) {
      html += '<div class="sect" style="padding:16px 0 6px">' + sectHead('المسير المعتمد', '') + '</div>';
      html += posted.map(function (p) {
        return '<div class="row-item" style="margin-bottom:8px"><div class="info"><b>' + esc(p.name) + '</b><span>' + esc(p.no) + ' • ' + P.fmtDate(p.date) +
          (num(p.absenceDays) ? ' • غياب ' + p.absenceDays : '') + (num(p.advanceRecovered) ? ' • سلفة ' + money(p.advanceRecovered) : '') +
          (p.paid ? '' : ' • لم يُدفع') + '</span></div>' +
          '<div class="amt" style="color:var(--navy)">' + money(p.net) + '</div>' +
          '<button class="mini" data-payslip="' + esc(p.id) + '">' + IC.print + '</button>' +
          '<button class="mini red" data-payvoid="' + esc(p.id) + '">' + IC.trash + '</button></div>';
      }).join('');
      var tot = posted.reduce(function (a, p) { return a + num(p.net); }, 0);
      html += '<div class="card" style="display:flex;justify-content:space-between;margin-top:8px"><span style="font-size:12.5px;font-weight:800">إجمالي صافي المسير</span><b>' + money(tot) + ' ' + cur + '</b></div>';
    }
    html += '</div>';
    return html;
  }

  function viewCount() {
    if(!P.can('count'))return topbar()+lockCard('الجرد اليدوي محتاج صلاحية.');
    var cur = S.settings.currency || 'ج.م';
    var c=S.ui.count||(S.ui.count=Object.create(null));
    var q=String(S.ui.countQ||'').trim().toLowerCase(), limit=S.ui.countLimit||50;
    var rows=P.stockCountRows(), shown=q?rows.filter(function(r){return P.matchProduct(P.productById(r.productId),q);}):rows;
    var diffs = 0, val = 0;
    rows.forEach(function (r) {
      if (c[r.productId] == null || c[r.productId] === '') return;
      var d = Math.round((num(c[r.productId]) - r.system) * 1000) / 1000;
      if (d) { diffs++; val += d * num((P.productById(r.productId) || {}).cost); }
    });
    var html = head('جرد المخزون', 'اكتب الكمية اللي عدّيتها، والتطبيق يحسب الفرق');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="note">الفرق بيتسجل كتسوية بسبب «جرد»، مش تعديل مباشر — عشان تعرف بعدين ليه الرصيد اتغيّر.</div>';
    html += '<div class="card" style="margin-top:10px;display:flex;justify-content:space-between"><span style="font-size:12px;color:var(--muted);font-weight:700">أصناف فيها فرق</span><b id="cntDiffs">' + diffs + '</b></div>';
    if(P.can('seeCost'))html += '<div class="card" style="margin-top:8px;display:flex;justify-content:space-between"><span style="font-size:12px;color:var(--muted);font-weight:700">قيمة الفرق بسعر الشراء</span><b id="cntVal" style="color:' + (val < 0 ? '#C44A3A' : 'var(--navy)') + '">' + money(val) + ' ' + cur + '</b></div>';
    html+='<div class="field" style="margin-top:10px"><label for="countQ">بحث بالاسم أو الباركود</label><input autocomplete="off" id="countQ" value="'+esc(S.ui.countQ||'')+'"></div>';
    html += '<div style="margin-top:12px">' + shown.slice(0,limit).map(function (r) {
      var v = c[r.productId];
      var d = v == null || v === '' ? null : Math.round((num(v) - r.system) * 1000) / 1000;
      return '<div style="display:flex;align-items:center;gap:8px;padding:9px 0;border-bottom:1px dotted var(--line)">' +
        '<div style="flex:1;min-width:0"><b style="font-size:12.5px;display:block;white-space:normal;overflow-wrap:anywhere;line-height:1.35">' + esc(r.name) + '</b>' +
        '<span style="font-size:10.5px;color:var(--muted);font-weight:700">على النظام ' + P.fmtQty(r.system) + ' ' + esc(r.unit) + '</span></div>' +
        '<input autocomplete="off" data-cnt="' + esc(r.productId) + '" type="text" inputmode="decimal" dir="ltr" min="0" step=".001" inputmode="decimal" value="' + (v == null ? '' : esc(v)) + '" placeholder="—" style="width:78px;padding:8px;border-radius:10px;border:1px solid var(--line);text-align:center">' +
        '<span style="width:62px;text-align:center;font-size:11.5px;font-weight:800;color:' + (d == null ? 'var(--muted)' : d === 0 ? '#2E9E63' : d > 0 ? 'var(--navy)' : '#C44A3A') + '">' + (d == null ? '' : d === 0 ? 'مطابق' : (d > 0 ? '+' : '') + P.fmtQty(d)) + '</span></div>';
    }).join('') + '</div>';
    if(!shown.length)html+='<div class="empty">مفيش منتجات مطابقة.</div>';
    if(shown.length>limit)html+='<button class="btn btn-ghost btn-block" data-act="morecount">اعرض أصناف أكتر</button>';
    html += '<button class="btn btn-gold btn-block" style="margin-top:14px" data-act="savecount">سجّل الجرد</button>';
    html += '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-act="clearcount">امسح اللي كتبته</button>';
    html += '</div>';
    return html;
  }

  function viewPrices() {
    if(!P.can('editPrice'))return topbar()+lockCard('تعديل الأسعار محتاج صلاحية.');
    var cur = S.settings.currency || 'ج.م';
    var pct = S.ui.pct == null ? '' : S.ui.pct;
    var rnd = S.ui.round == null ? '' : S.ui.round;
    var cat = S.ui.priceCat || '';
    var list = S.products.filter(function (p) { return !cat || String(p.category || '') === cat; });
    var html = head('تعديل أسعار المنتجات', 'تغيير نسبة على مجموعة أصناف مرة واحدة');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="field"><label>التصنيف</label><select id="prCat"><option value="">كل الأصناف (' + S.products.length + ')</option>' +
      P.categories().map(function (c2) { return '<option value="' + esc(c2) + '"' + (cat === c2 ? ' selected' : '') + '>' + esc(c2) + '</option>'; }).join('') + '</select></div>';
    html += '<div class="grid2"><div class="field"><label>نسبة التغيير %</label><input autocomplete="off" id="prPct" type="text" inputmode="decimal" value="' + esc(pct) + '" placeholder="10 أو -5"></div>' +
      '<div class="field"><label>تقريب لأقرب</label><input autocomplete="off" id="prRound" type="text" inputmode="decimal" value="' + esc(rnd) + '" placeholder="5 أو 0.5"></div></div>';
    if (pct !== '' && num(pct) !== 0) {
      html += '<div class="card" style="margin-top:8px"><div style="font-size:12px;font-weight:800;margin-bottom:6px">معاينة (' + list.length + ' صنف)</div>' +
        list.slice(0, 6).map(function (p) {
          var v = num(p.price) * (1 + num(pct) / 100);
          v = num(rnd) > 0 ? Math.round(v / num(rnd)) * num(rnd) : Math.round(v * 100) / 100;
          return '<div style="display:flex;justify-content:space-between;font-size:12px;padding:3px 0"><span>' + esc(p.name) + '</span><b>' + money(p.price) + ' ← ' + money(v) + '</b></div>';
        }).join('') + '</div>';
    }
    html += '<button class="btn btn-gold btn-block" style="margin-top:12px" data-act="applyprices">طبّق التغيير</button>';
    html += '<div class="foot">التغيير بيتسجل على الصنف بتاريخه، والأسعار القديمة في الفواتير القديمة مش بتتغير.</div>';
    html += '</div>';
    return html;
  }

  function viewDamaged() {
    var cur = S.settings.currency || 'ج.م';
    var html = head('المنتجات التالفة', 'خروج بضاعة من المخزن بسبب تلف');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="field"><label>الصنف</label><input autocomplete="off" id="dmgProd" list="prodList" placeholder="اكتب اسم الصنف"><datalist id="prodList">' +
      S.products.map(function (p) { return '<option value="' + esc(p.name) + '">' + esc(p.barcode || '') + '</option>'; }).join('') + '</datalist></div>';
    html += '<div class="field"><label>الكمية التالفة</label><input autocomplete="off" id="dmgQty" type="text" inputmode="decimal" dir="ltr" placeholder="0"></div>';
    html += '<div class="field"><label>السبب (اختياري)</label><input autocomplete="off" id="dmgNote" placeholder="مثال: كسر في النقل"></div>';
    html += '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="savedamage">سجّل التلف</button>';
    html += '<div class="sect" style="padding:16px 0 6px">' + sectHead('آخر التوالف', '') + '</div>';
    var rows = S.ledger.filter(function (e) { return e.type === 'damage'; }).slice(-12).reverse();
    if (!rows.length) html += '<div class="empty" style="padding:14px"><h3>مفيش توالف مسجلة</h3></div>';
    else html += rows.map(function (e) {
      return '<div class="row-item" style="margin-bottom:8px"><div class="info"><b>' + esc(e.name) + '</b><span>' + P.fmtDate(e.date) + ' ' + P.fmtTime(e.ts) + ' • ' + esc(e.ref) + (e.memo ? ' • ' + esc(e.memo) : '') + '</span></div>' +
        '<div class="amt" style="color:#C44A3A">' + P.fmtQty(Math.abs(e.qty)) + '</div></div>';
    }).join('');
    html += '</div>';
    return html;
  }

  function viewTransfer() {
    var cur = S.settings.currency || 'ج.م';
    var html = head('التحويل بين العملاء', 'نقل رصيد من حساب عميل لحساب عميل');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="note">بيتسجل سندين متقابلين بنفس الرقم: تحصيل من الأول وتحميل على التاني، فالأرصدة تفضل مفهومة.</div>';
    html += '<div class="field" style="margin-top:10px"><label>من عميل</label><select id="trFrom">' + S.customers.map(function (c) { return '<option value="' + esc(c.id) + '">' + esc(c.name) + ' — مديون ' + money(P.customerOwed(c.id)) + '</option>'; }).join('') + '</select></div>';
    html += '<div class="field"><label>إلى عميل</label><select id="trTo">' + S.customers.map(function (c) { return '<option value="' + esc(c.id) + '">' + esc(c.name) + '</option>'; }).join('') + '</select></div>';
    html += '<div class="field"><label>المبلغ (' + cur + ')</label><input autocomplete="off" id="trAmt" type="text" inputmode="decimal" dir="ltr" placeholder="0"></div>';
    html += '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="savetransfer">سجّل التحويل</button>';
    html += '</div>';
    return html;
  }

  function viewDisplay() {
    var cur = S.settings.currency || 'ج.م';
    var list = S.products.slice(0, 200);
    var idx = S.ui.dispIdx || 0;
    var p = list[idx];
    var html = '<div style="background:var(--navy);min-height:100vh;padding:18px 16px 30px;color:#FBF3E2">';
    html += '<div style="display:flex;justify-content:space-between;align-items:center"><b style="font-size:15px">شاشة عرض الأسعار</b>' +
      '<button class="mini" style="background:rgba(255,255,255,.14);color:#FBF3E2;width:auto;min-width:52px;padding:0 12px;font-size:12px" data-go="#/more">إغلاق</button></div>';
    if (!p) { html += '<div style="text-align:center;padding:60px 10px">مفيش أصناف</div>'; }
    else {
      html += '<div style="text-align:center;margin-top:26px">' +
        '<div style="font-size:13px;color:var(--gold-light);font-weight:800">' + esc(S.settings.shopName || '') + '</div>' +
        '<div style="font-size:30px;font-weight:900;margin-top:18px;line-height:1.4">' + esc(p.name) + '</div>' +
        '<div style="font-size:54px;font-weight:900;color:var(--gold);margin-top:10px;direction:ltr">' + money(p.price) + '</div>' +
        '<div style="font-size:18px;color:var(--gold-light);font-weight:800">' + esc(cur) + '</div>' +
        (num(p.price2) > 0 ? '<div style="font-size:16px;color:#FBF3E2;opacity:.85;margin-top:10px">الجملة ' + money(p.price2) + ' ' + esc(cur) + '</div>' : '') +
        '</div>';
      html += '<div style="display:flex;gap:10px;margin-top:34px">' +
        '<button class="btn btn-ghost" style="flex:1;background:rgba(255,255,255,.12);color:#FBF3E2;border:0" data-act="dispPrev">السابق</button>' +
        '<button class="btn btn-gold" style="flex:1" data-act="dispNext">التالي</button></div>';
      html += '<div class="foot" style="color:rgba(251,243,226,.6)">' + (idx + 1) + ' من ' + list.length + '</div>';
    }
    html += '</div>';
    return html;
  }

  function viewPurchaseReturn(id) {
    var pur = S.purchases.filter(function (x) { return x.id === id; })[0];
    if (!pur) return topbar() + '<div class="empty"><h3>فاتورة الشراء مش موجودة</h3></div>';
    var cur = S.settings.currency || 'ج.م';
    var html = head('مرتجع مشتريات ' + pur.no, (pur.supplier || 'مورد') + ' • ' + P.fmtDate(pur.date));
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="note">الكمية اللي بترجّعها بتخرج من المخزن وبتقلل اللي ليك عند المورد. مش هينفع ترجّع أكتر من اللي اتشرى.</div>';
    html += '<div style="margin-top:12px">' + (pur.lines || []).map(function (l) {
      var already = P.purchaseReturnedQty(pur.id, l.productId);
      var left = num(l.qty) - already;
      return '<div style="display:flex;align-items:center;gap:8px;padding:9px 0;border-bottom:1px dotted var(--line)">' +
        '<div style="flex:1"><b style="font-size:12.5px">' + esc(l.name) + '</b><span style="display:block;font-size:10.5px;color:var(--muted);font-weight:700">اتشرى ' + P.fmtQty(l.qty) + ' • رجع ' + P.fmtQty(already) + ' • متبقي ' + P.fmtQty(left) + '</span></div>' +
        '<input autocomplete="off" class="prqty" data-pid="' + esc(l.productId) + '" type="text" inputmode="decimal" dir="ltr" placeholder="0" style="width:80px;padding:8px;border-radius:10px;border:1px solid var(--line);text-align:center"' + (left <= 0 ? ' disabled' : '') + '></div>';
    }).join('') + '</div>';
    html += '<button class="btn btn-gold btn-block" style="margin-top:14px" data-act="saveretpurchase">سجّل المرتجع</button>';
    html += '</div>';
    return html;
  }

  /* ---------- شاشة التحديث ---------- */
  var UPD_UI = { state: '', info: null, busy: 0, pct: 0, msg: '', pending: null };
  function updKb(n) { n = Number(n) || 0; return n > 1048576 ? (Math.round(n / 104857.6) / 10) + ' ميجا' : Math.max(1, Math.round(n / 1024)) + ' كيلو'; }
  function updPaint() {
    var box = document.getElementById('updBody');
    if (!box) return;
    var st = UPD_UI.state, info = UPD_UI.info || {}, h = '';
    if (UPD_UI.busy) {
      h += '<div style="font-weight:800;color:#12294A">بينزّل التحديث… ' + UPD_UI.pct + '%</div>' +
        '<div style="height:8px;border-radius:6px;background:#E9EEF5;margin-top:8px;overflow:hidden"><div style="height:100%;width:' + UPD_UI.pct + '%;background:#B8912E"></div></div>';
    } else if (st === 'new') {
      h += '<div style="font-weight:800;color:#12294A">نسخة جديدة ' + esc(info.name || info.ver) + (info.bytes ? ' · ' + updKb(info.bytes) : '') + '</div>';
      if (info.notes) h += '<div style="margin-top:6px;line-height:1.7">' + esc(info.notes) + '</div>';
      h += '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="updget">نزّل التحديث</button>';
    } else if (st === 'ready') {
      h += '<div style="font-weight:800;color:#1F6B3A">التحديث اتحمّل واتأكد منه</div>' +
        '<div style="margin-top:6px;line-height:1.7">هيشتغل أول ما تقفل التطبيق وتفتحه تاني، أو دوس الزرار ده دلوقتي.</div>' +
        '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="updapply">شغّل التحديث دلوقتي</button>';
    } else if (st === 'pending') {
      h += '<div style="font-weight:800;color:#1F6B3A">التحديث جاهز ومستني فتحة جديدة</div>' +
        '<div style="margin-top:6px;line-height:1.7">اقفل التطبيق وافتحه، أو دوس الزرار.</div>' +
        '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="updapply">شغّل التحديث دلوقتي</button>';
    } else if (st === 'none') {
      h += '<div style="font-weight:800;color:#1F6B3A">إنت على آخر نسخة</div><div style="margin-top:6px">مفيش تحديث جديد دلوقتي.</div>';
    } else if (st === 'shell') {
      h += '<div style="font-weight:800;color:#7A5300">النسخة الجديدة محتاجة تحديث التطبيق نفسه</div>' +
        '<div style="margin-top:6px;line-height:1.7">دي نسخة كبيرة فيها حاجة جديدة في التطبيق نفسه، مش في الكود اللي بيتحدّث لوحده. هتوصلك بالطريقة العادية.</div>';
    } else if (st === 'offline') {
      h += '<div style="font-weight:800;color:#7A5300">مفيش نت دلوقتي</div><div style="margin-top:6px">جرّب تاني لما النت يرجع. التطبيق شغال عادي.</div>';
    } else if (st === 'error') {
      h += '<div style="font-weight:800;color:#8C2F22">' + (UPD_UI.msg || 'مش قادر يقرا التحديث دلوقتي') + '</div><div style="margin-top:6px">التطبيق شغال عادي، جرّب تاني بعدين.</div>';
    } else {
      h += '<div>بيفحص…</div>';
    }
    box.innerHTML = h;
    /* الأزرار دي بتتكتب بعد الرسم، فبنربطها هنا على طول */
    var g = box.querySelector('[data-act="updget"]'); if (g) g.onclick = updGet2;
    var ap = box.querySelector('[data-act="updapply"]'); if (ap) ap.onclick = updApply2;
  }
  function updRun(force) {
    UPD_UI.state = ''; UPD_UI.msg = ''; updPaint();
    return P.updatePending().then(function (rec) {
      UPD_UI.pending = rec || null;
      if (rec) { UPD_UI.state = 'pending'; updPaint(); if (!force) return null; }
      return P.updateCheck().then(function (r) {
        if (r && r.state === 'new') { UPD_UI.state = 'new'; UPD_UI.info = r.info; }
        else if (r && r.state === 'shell') { UPD_UI.state = 'shell'; UPD_UI.info = r.info; }
        else if (r && r.state === 'none') { UPD_UI.state = UPD_UI.pending ? 'pending' : 'none'; }
        else { UPD_UI.state = (r && r.state) || 'error'; UPD_UI.msg = r && r.code === 'nofeed' ? 'التحديث مش متظبط في النسخة دي' : ''; }
        updPaint();
        return r;
      });
    }).catch(function () { UPD_UI.state = 'error'; updPaint(); return null; });
  }
  function updGet2() {
    if (!UPD_UI.info || UPD_UI.busy) return;
    UPD_UI.busy = 1; UPD_UI.pct = 0; updPaint();
    P.updateDownload(UPD_UI.info, function (got, total) {
      var pct = total ? Math.min(99, Math.round(got * 100 / total)) : Math.min(99, Math.round(got / 40000));
      if (pct !== UPD_UI.pct) { UPD_UI.pct = pct; updPaint(); }
    }).then(function (res) {
      UPD_UI.busy = 0; UPD_UI.pct = 0;
      if (res && res.ok) { UPD_UI.state = 'ready'; UPD_UI.pending = { ver: res.ver, name: res.name }; }
      else {
        UPD_UI.state = 'error';
        UPD_UI.msg = res && res.code === 'sha' ? 'الملف اللي نزل مش مطابق — اترفض ومش هيتشغّل'
          : res && res.code === 'net' ? 'النت قطع قبل ما التحديث يكمل — جرّب تاني'
            : res && res.code === 'store' ? 'مش قادر أحفظ التحديث على الموبايل'
              : 'التحديث مش نازل صح — جرّب تاني';
      }
      updPaint();
    });
  }
  function updApply2() { P.updateApply(); }

  /* ---------- أعمار الديون ---------- */
  /* ---------- سجل التغييرات ---------- */
  window.__clQ = function (v) {
    S.ui.clQ = String(v || '');
    var keep = document.activeElement === document.getElementById('clQ');
    render();
    if (keep) { var el = document.getElementById('clQ'); if (el) { el.focus(); try { el.setSelectionRange(el.value.length, el.value.length); } catch (e) { } } }
  };

  function viewChangeLog() {
    var all = P.changeLog();
    var kind = S.ui.clKind || 'all';
    var q = String(S.ui.clQ || '').trim().toLowerCase();
    var kinds = [];
    all.forEach(function (r) { if (kinds.indexOf(r.kind) < 0) kinds.push(r.kind); });
    var rows = all.filter(function (r) {
      if (kind !== 'all' && r.kind !== kind) return false;
      if (!q) return true;
      return (String(r.target || '') + ' ' + String(r.by || '') + ' ' + String(r.after || '') + ' ' + String(r.before || '')).toLowerCase().indexOf(q) >= 0;
    });
    var html = head('سجل التغييرات', 'مين غيّر إيه وإمتى — قبل وبعد');
    html += '<div style="padding:12px 14px 0"><input autocomplete="off" id="clQ" value="' + esc(S.ui.clQ || '') + '" placeholder="دوّر باسم صنف أو مستخدم أو قيمة" oninput="window.__clQ(this.value)"></div>';
    html += '<div class="au-tabs" style="margin-top:10px;flex-wrap:wrap">' +
      '<button type="button" class="au-tab' + (kind === 'all' ? ' on' : '') + '" data-act="clkind" data-k="all">الكل (' + all.length + ')</button>' +
      kinds.map(function (k) {
        return '<button type="button" class="au-tab' + (kind === k ? ' on' : '') + '" data-act="clkind" data-k="' + esc(k) + '">' + esc(k) + '</button>';
      }).join('') + '</div>';
    if (!rows.length) {
      html += '<div class="empty"><h3>' + (all.length ? 'مفيش نتايج للبحث ده' : 'مفيش تغييرات مسجلة لسه') + '</h3>' +
        '<span>أي تعديل على سعر أو تكلفة أو إعداد بيتسجل هنا لوحده.</span></div>';
    } else {
      html += '<div class="list" style="margin-top:10px">' + rows.slice(0, 200).map(function (r) {
        var when = '';
        try { var d = new Date(r.at); when = P.fmtDate(d.toISOString().slice(0, 10)) + ' · ' + ('0' + d.getHours()).slice(-2) + ':' + ('0' + d.getMinutes()).slice(-2); } catch (e) { when = String(r.at || ''); }
        return '<div class="row-item" style="align-items:flex-start"><div class="info" style="flex:1">' +
          '<b>' + esc(r.kind) + (r.target ? ' — ' + esc(r.target) : '') + '</b>' +
          '<span style="display:block;line-height:1.7">' + (r.after ? esc(r.after) : '') + '</span>' +
          (r.before ? '<span style="display:block;color:#8A94A6">قبل: ' + esc(r.before) + '</span>' : '') +
          '<span style="display:block;color:#8A94A6;font-size:11px">' + esc(when) + (r.by ? ' · ' + esc(r.by) : '') + '</span>' +
          '</div></div>';
      }).join('') + '</div>';
      html += '<div class="foot">بيتحفظ آخر 400 تغيير على الجهاز.</div>';
    }
    html += '<div style="padding:14px 16px 30px"><button class="btn btn-ghost btn-block" data-act="clclear">امسح السجل</button></div>';
    return html;
  }

  function agingPrintHTML() {
    var rep = P.agingReport(), cur = S.settings.currency || 'ج.م';
    function block(title, part) {
      var rows = part.rows.map(function (r) {
        return '<tr><td style="text-align:right">' + esc(r.name || '—') + '</td>' +
          r.b.map(function (v) { return '<td>' + (v ? money(v) : '—') + '</td>'; }).join('') +
          '<td><b>' + money(r.total) + '</b></td></tr>';
      }).join('');
      return '<h3 style="margin:14px 0 6px">' + esc(title) + ' — ' + money(part.total) + ' ' + esc(cur) + '</h3>' +
        '<table class="print-table"><tr><th>الاسم</th><th>لحد 30</th><th>31-60</th><th>61-90</th><th>+90</th><th>الإجمالي</th></tr>' + rows + '</table>';
    }
    return '<div style="padding:10px"><h2>أعمار الديون — ' + esc(P.fmtDate(P.todayISO())) + '</h2>' +
      block('اللي عند العملاء', rep.customers) + block('اللي للموردين', rep.suppliers) + '</div>';
  }

  function viewAging() {
    var tab = S.ui.agingTab === 'sup' ? 'sup' : 'cust';
    var rep = P.agingReport();
    var cur = S.settings.currency || 'ج.م';
    var part = tab === 'sup' ? rep.suppliers : rep.customers;
    var title = tab === 'sup' ? 'اللي عليك للموردين' : 'اللي عند العملاء';
    var html = head('أعمار الديون', 'مين مديون لك ومن إمتى');
    html += '<div class="au-tabs" style="margin-top:12px">' +
      '<button type="button" class="au-tab' + (tab === 'cust' ? ' on' : '') + '" data-go="#/aging">العملاء</button>' +
      '<button type="button" class="au-tab' + (tab === 'sup' ? ' on' : '') + '" data-act="agingtab" data-tab="sup">الموردين</button>' +
      '</div>';
    html += '<div style="padding:12px 14px 0"><div class="card" style="display:flex;justify-content:space-between;align-items:center">' +
      '<div><div style="font-size:11.5px;color:var(--muted);font-weight:700">' + esc(title) + '</div>' +
      '<div style="font-size:20px;font-weight:900;color:#12294A;direction:ltr;text-align:right">' + money(part.total) + ' ' + esc(cur) + '</div></div>' +
      '<div style="font-size:11px;color:var(--muted);font-weight:700">' + part.rows.length + (tab === 'sup' ? ' مورد' : ' عميل') + '</div></div></div>';
    if (!part.rows.length) {
      html += '<div class="empty"><h3>' + (tab === 'sup' ? 'مفيش فلوس عليك لموردين' : 'مفيش فلوس عند عملاء') + '</h3></div>';
    } else {
      html += '<div class="card" style="margin:10px 14px;padding:0;overflow:hidden"><table style="width:100%;border-collapse:collapse;font-size:11.5px">' +
        '<tr style="background:#F6F8FB;color:#5A6B7C;font-weight:800"><th style="text-align:right;padding:8px 6px">' + (tab === 'sup' ? 'المورد' : 'العميل') + '</th>' +
        '<th>لحد 30</th><th>31-60</th><th>61-90</th><th>أكتر من 90</th><th>الإجمالي</th></tr>';
      part.rows.forEach(function (r) {
        var route = tab === 'sup' ? '#/suppliers' : '#/customers';
        html += '<tr style="border-top:1px solid #EEF1F6" data-go="' + route + '">' +
          '<td style="text-align:right;padding:8px 6px;font-weight:800">' + esc(r.name || '—') + '</td>' +
          r.b.map(function (v, i) {
            return '<td style="padding:8px 4px;text-align:left;direction:ltr' + (i === 3 && v > 0 ? ';color:#C44A3A;font-weight:800' : '') + '">' + (v ? money(v) : '—') + '</td>';
          }).join('') +
          '<td style="padding:8px 4px;text-align:left;direction:ltr;font-weight:900">' + money(r.total) + '</td></tr>';
      });
      html += '<tr style="background:#FBF7EE;border-top:2px solid #E9DFC8;font-weight:900"><td style="text-align:right;padding:9px 6px">الإجمالي</td>' +
        part.buckets.map(function (v) { return '<td style="padding:9px 4px;text-align:left;direction:ltr">' + (v ? money(v) : '—') + '</td>'; }).join('') +
        '<td style="padding:9px 4px;text-align:left;direction:ltr">' + money(part.total) + '</td></tr></table></div>';
      html += '<div class="note" style="margin:10px 14px 0">المبلغ بيتقسم على عمر الفاتورة من تاريخها، والمدفوع بيتخصم من الأقدم الأول. الخانة الحمرا معناها فلوس عدّت 90 يوم.</div>';
    }
    html += '<div style="padding:14px 16px 30px"><button class="btn btn-ghost btn-block" data-act="agingprint">اطبع</button></div>';
    return html;
  }

  function viewUpdate() {
    var html = head('تحديث البرنامج', 'بيجيب آخر نسخة من غير ما تنقل أي ملف');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="card"><div style="display:flex;justify-content:space-between;font-size:12.5px"><span>النسخة اللي عندك</span><b dir="ltr">' + esc(P.buildVer.name) + ' (' + P.buildVer.code + ')</b></div>' +
      '<div id="updBody" style="margin-top:10px;font-size:12.5px;color:var(--muted)">بيفحص…</div></div>';
    html += '<div class="note">التحديث بيغيّر كود البرنامج بس — مبيلمسش دفاترك ولا أصنافك ولا أي بيانات. لو النسخة الجديدة فيها مشكلة، البرنامج بيرجع للنسخة اللي جواه لوحده.</div>';
    html += '<div class="sect"><button class="btn btn-gold btn-block" data-act="updcheck">افحص تاني</button></div>';
    html += '</div>';
    setTimeout(function () { updRun(false); }, 40);
    return html;
  }

  function viewOpening() {
    if (!P.can('settings')) return topbar() + lockCard('الأرصدة الافتتاحية للمدير.');
    var cur = S.settings.currency || 'ج.م';
    var start = P.periodStart();
    var ref = 'OPENBAL-' + start;
    var rows = (S.ledger || []).filter(function (e) { return e.type === 'opening' && e.ref === ref; });
    var html = head('الأرصدة الافتتاحية', 'اللي المحل بدأ بيه في ' + P.fmtDate(start));
    html += '<div style="padding:14px 16px 30px">';
    if (rows.length) {
      var ds = 0, cs = 0;
      html += '<div class="card"><b>الأرصدة الافتتاحية مسجلة</b><div style="font-size:12px;color:var(--muted);margin-top:4px">اتسجلت بتاريخ ' + P.fmtDate(rows[0].date) + ' — مفيش تسجيل تاني لنفس السنة.</div>';
      html += rows.map(function (r) {
        ds += num(r.debit); cs += num(r.credit);
        return '<div style="display:flex;justify-content:space-between;font-size:12.5px;padding:5px 0;border-bottom:1px dotted var(--line)"><span>' + esc(P.accountName(r.code)) + (r.name ? ' — ' + esc(r.name) : '') + '</span><b style="direction:ltr">' + money(num(r.debit) || num(r.credit)) + ' ' + cur + '</b></div>';
      }).join('');
      html += '<div style="display:flex;justify-content:space-between;font-weight:800;margin-top:8px"><span>مدين / دائن</span><span style="direction:ltr">' + money(ds) + ' / ' + money(cs) + '</span></div></div>';
      html += '<div class="sect"><button class="btn btn-ghost btn-block" data-go="#/ledger">شوف القيد في دفتر اليومية</button></div>';
    } else {
      html += '<div class="note">اكتب أرصدة أول المدة زي ما هي في دفاترك. اللي تسيبه فاضي يبقى صفر. الفرق بين الأصول والالتزامات بيتحسب رأس مال، والقيد بيترحّل مرة واحدة بس على ' + P.fmtDate(start) + '.</div>';
      html += '<div class="field"><label>النقدية في الصندوق</label><input autocomplete="off" id="ob1000" type="text" inputmode="decimal" dir="ltr" placeholder="0"></div>';
      html += '<div class="field"><label>البنك</label><input autocomplete="off" id="ob1010" type="text" inputmode="decimal" dir="ltr" placeholder="0"></div>';
      html += '<div class="field"><label>المحافظ الإلكترونية</label><input autocomplete="off" id="ob1020" type="text" inputmode="decimal" dir="ltr" placeholder="0"></div>';
      if ((S.customers || []).length) {
        html += '<div class="sect">' + sectHead('اللي عند العملاء', '') + '</div>';
        html += (S.customers || []).map(function (c) {
          return '<div class="field"><label>' + esc(String(c.name || '').trim()) + '</label><input autocomplete="off" id="oc_' + esc(c.id) + '" type="text" inputmode="decimal" dir="ltr" placeholder="0"></div>';
        }).join('');
      }
      var supNames = {};
      (S.purchases || []).forEach(function (p) { if (p.supplier) supNames[String(p.supplier).trim()] = 1; });
      (S.suppliers || []).forEach(function (s) { if (s.name) supNames[String(s.name).trim()] = 1; });
      if (Object.keys(supNames).length) {
        html += '<div class="sect">' + sectHead('اللي للموردين', '') + '</div>';
        html += Object.keys(supNames).map(function (n, i) {
          return '<div class="field"><label>' + esc(n) + '</label><input autocomplete="off" id="os_' + i + '" data-sup="' + esc(n) + '" type="text" inputmode="decimal" dir="ltr" placeholder="0"></div>';
        }).join('');
      }
      html += '<button class="btn btn-gold btn-block" style="margin-top:12px" data-act="saveopening">رحّل الأرصدة الافتتاحية</button>';
    }
    html += '</div>';
    return html;
  }

  function viewSync() {
    var mgr = P.managerUnlocked();
    var st = window.SDSync ? window.SDSync.state() : { pushed: 0, pulled: 0, at: 0, err: '' };
    var pend = window.SDSync ? window.SDSync.pendingCount() : 0;
    var on = S.settings.syncOn !== false;
    var online = (typeof navigator === 'undefined') || navigator.onLine !== false;
    var localOnly = !!(S.session && S.session.local);
    var html = head('المزامنة', 'الموبايل والكمبيوتر على نفس الدفاتر');
    html += '<div style="padding:14px 16px 30px">';
    /* الحالة الأول: الحقيقة قبل أي زرار */
    if (!online) {
      html += '<div class="card" style="border-color:#E0C27A;background:#FDF7E7">' +
        '<div style="font-size:14px;font-weight:800">مش متصل — كل حاجة على الموبايل</div>' +
        '<div style="font-size:12.5px;font-weight:700;margin-top:5px">البيع والطباعة والتقارير شغالين وبيتحفظوا على الجهاز. المستني يطلع للسيرفر: <b>' + pend + '</b> حركة.</div>' +
        '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:5px">أول ما النت يرجع، ادخل بحساب المدير بالإيميل مرة واحدة وابدأ المزامنة.</div></div>';
    } else if (localOnly) {
      html += '<div class="card" style="border-color:#E0C27A;background:#FDF7E7">' +
        '<div style="font-size:14px;font-weight:800">إنت داخل برقم المالك — أوف لاين</div>' +
        '<div style="font-size:12.5px;font-weight:700;margin-top:5px">الدفاتر كلها على الموبايل، والمستني يطلع للسيرفر: <b>' + pend + '</b> حركة.</div>' +
        '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:5px">المزامنة محتاجة دخول المدير بالإيميل مرة واحدة — الرقم السري بيفتح البرنامج بس، مش بيرفع بيانات على السيرفر.</div></div>' +
        '<button class="btn btn-gold btn-block" style="margin-top:10px" data-go="#/login">دخول المدير بالإيميل</button>';
    } else if (!mgr) {
      html += '<div class="card" style="border-color:#E0C27A;background:#FDF7E7">' +
        '<div style="font-size:14px;font-weight:800">المزامنة محتاجة دخول المدير</div>' +
        '<div style="font-size:12.5px;font-weight:700;margin-top:5px">مفيش حاجة ناقصة في الدفاتر — كلها على الموبايل. المستني يطلع للسيرفر: <b>' + pend + '</b> حركة.</div>' +
        '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:5px">دخول المدير بالإيميل محتاج نت. من غير نت البرنامج شغال عادي بالرقم السري.</div></div>' +
        '<button class="btn btn-gold btn-block" style="margin-top:10px" data-go="#/login">دخول المدير</button>';
    }
    html += '<div class="note">البيع بيتم على الجهاز الأول وبعدين بيتبعت للسيرفر. لو النت قطع، البيع بيكمل واللي مش اتبعت بيتزامن لوحده أول ما يرجع.</div>' +
      '<div class="note" style="margin-top:8px">اللي بيطلع من الموبايل هنا: بيانات المتجر (الأصناف والفواتير والحركات) بتروح لحسابك انت على Firebase، وبتتخزن عند جوجل بشكل عادي مش مشفر من ناحيتنا. مفيش حاجة بتطلع غير لما تدخل بحساب المدير وتكون المزامنة مفتوحة.</div>' +
      '<div class="note" style="margin-top:8px">المزامنة بتحتاج دخول المدير الأول. من غير الدخول ده، الفواتير بتتحفظ على الموبايل عادي بس مش بتطلع للسيرفر.</div>';
    if (!P.isManager()) {
      html += '<div class="card" style="margin-top:12px"><b style="font-size:13px">المزامنة بتشتغل بحساب المدير</b>' +
        '<div style="font-size:12px;color:var(--muted);margin-top:4px">دخل بحساب المدير عشان الدفاتر تتزامن.</div></div>' +
        '<button class="btn btn-gold btn-block" style="margin-top:10px" data-go="#/login">دخول المدير</button>';
    } else {
      html += '<div class="card" style="margin-top:12px">' +
        '<div style="display:flex;justify-content:space-between;font-size:12.5px;font-weight:700"><span style="color:var(--muted)">حالة المزامنة</span><b>' + (on ? 'مفتوحة' : 'مقفولة') + '</b></div>' +
        '<div style="display:flex;justify-content:space-between;font-size:12.5px;font-weight:700;margin-top:4px"><span style="color:var(--muted)">مستني يتبعت</span><b>' + pend + ' حركة</b></div>' +
        '<div style="display:flex;justify-content:space-between;font-size:12.5px;font-weight:700;margin-top:4px"><span style="color:var(--muted)">آخر مزامنة</span><b>' + (st.at ? P.fmtDate(P.todayISO(new Date(st.at))) + ' ' + P.fmtTime(st.at) : 'لسه') + '</b></div>' +
        '<div style="display:flex;justify-content:space-between;font-size:12.5px;font-weight:700;margin-top:4px"><span style="color:var(--muted)">اتبعت / اتنزل</span><b>' + st.pushed + ' / ' + st.pulled + '</b></div>' +
        (st.conflicts ? '<div class="warn">فيه '+st.conflicts+' سجل متعارض. مفيش نسخة اتكتبت فوق التانية.</div>' : '') +
        (st.err ? '<div class="warn" style="margin-top:8px">آخر محاولة فيها مشكلة: ' + esc(st.err) + '</div>' : '') +
        '</div>';
      html += online
        ? '<button class="btn btn-gold btn-block" style="margin-top:10px" data-act="synconce">زامن دلوقتي</button>'
        : '<button class="btn btn-ghost btn-block" style="margin-top:10px" data-act="syncoffline">زامن دلوقتي</button>';
      html += '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-act="synctoggle">' + (on ? 'اقفل المزامنة' : 'افتح المزامنة') + '</button>';
      html += '<div class="foot">لو نفس السجل اتعدل على جهازين، التطبيق مش هيستبدل أي نسخة تلقائي. راجع التعارض قبل تعديل الدفاتر.</div>';
    }
    html += '</div>';
    return html;
  }

  /* طرق السداد الأربعة: نقدي، محفظة إلكترونية، إنستاباي، حساب بنكي */
  var VPAY = [
    { id: 'cash', label: 'نقدي', acc: '1000' },
    { id: 'vcash', label: 'محفظة إلكترونية', acc: '1020' },
    { id: 'instapay', label: 'إنستاباي', acc: '1020' },
    { id: 'bank', label: 'حساب بنكي', acc: '1010' }
  ];
  function viewVouchers() {
    var cur = S.settings.currency || 'ج.م';
    var kind = S.ui.vkind || 'in';
    var vm = S.ui.vpay || 'cash';
    var editing = S.ui.vedit ? S.vouchers.filter(function (x) { return x.id === S.ui.vedit; })[0] : null;
    if (!editing) S.ui.vedit = null;
    var html = head(kind === 'in' ? 'مقبوضات' : 'سند صرف', editing ? ('تعديل ' + esc(editing.no) + ' — التعديل بيسجل قيد تصحيح ومبيمسحش الأصل') : 'ورقة موقعة على كل حركة فلوس');
    html += '<div style="padding:14px 16px 30px">';
    if (editing) html += '<div class="note" style="margin-bottom:10px">بتعدّل ' + esc(editing.no) + ' (' + money(editing.amount) + ' ' + cur + '). الحفظ بيلغي الأصل بقيد تصحيح ويسجل السند الصح، والأصل بيفضل في السجل.</div>';
    html += '<div class="seg"><button class="' + (kind === 'in' ? 'on' : '') + '" data-vkind="in">مقبوضات — استلمنا</button>' +
      '<button class="' + (kind === 'out' ? 'on' : '') + '" data-vkind="out">صرف — دفعنا</button></div>';
    html += '<div class="field" style="margin-top:12px"><label>' + (kind === 'in' ? 'استلمنا من' : 'دفعنا إلى') + '</label>' +
      '<input autocomplete="off" id="vParty" list="custList" value="' + esc(S.ui.vparty || '') + '" placeholder="' + (kind === 'in' ? 'اسم العميل' : 'اسم المورد') + '">' +
      '<datalist id="custList">' + S.customers.map(function (c) { return '<option value="' + esc(c.name) + '">' + esc(c.phone || '') + '</option>'; }).join('') + '</datalist></div>';
    html += '<div class="field" style="margin-top:6px"><label>المبلغ (' + cur + ')</label><input autocomplete="off" id="vAmt" type="text" inputmode="decimal" dir="ltr" value="' + esc(S.ui.vamt || '') + '" placeholder="0"></div>';
    html += '<div style="font-size:11.5px;font-weight:800;color:var(--muted);margin:10px 0 6px">طريقة الدفع</div>';
    html += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">' + VPAY.map(function (m) {
      var on = m.id === vm;
      return '<button data-vpay="' + esc(m.id) + '" style="padding:10px;border-radius:14px;border:' + (on ? '2px solid #1D4FD8' : '1px solid #DCE7FB') + ';background:' + (on ? '#EEF3FC' : '#fff') + ';font-family:inherit;font-size:12.5px;font-weight:800;color:' + (on ? '#0F3AA8' : '#12325E') + '">' + esc(m.label) + '</button>';
    }).join('') + '</div>';
    html += '<div class="field" style="margin-top:10px"><label>بخصوص (اختياري)</label><input autocomplete="off" id="vRef" value="' + esc(S.ui.vref || '') + '" placeholder="رقم فاتورة أو بيان"></div>';
    html += '<button class="btn btn-gold btn-block" style="margin-top:12px" data-act="savevoucher">' + (editing ? 'حفظ التعديل' : ('سجّل ' + (kind === 'in' ? 'مقبوضات' : 'سند الصرف'))) + '</button>';
    if (editing) html += '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-act="cancelveedit">إلغاء التعديل</button>';
    html += '<div class="sect" style="padding:16px 0 6px">' + sectHead('السندات', S.vouchers.length + '') + '</div>';
    if (!S.vouchers.length) html += '<div class="empty" style="padding:14px"><h3>مفيش سندات لسه</h3><p>أول ما تقبض أو تدفع فلوس، اعمل سند واطبعه.</p></div>';
    else html += P.byNewest(S.vouchers).slice(0, 40).map(function (x) {
      var bal = P.voucherBalance(x);
      return '<div class="row-item" style="margin-bottom:8px;' + (x.voided ? 'opacity:.55' : '') + '"><div class="info"><b>' + esc(x.no) + ' • ' + esc(x.party || '—') + (x.voided ? ' • ملغي' : '') + '</b><span>' +
        (x.kind === 'in' ? 'مقبوضات' : 'صرف') + ' • ' + P.fmtDate(x.date) + ' ' + P.fmtTime(x.ts) + ' • ' + esc(P.payName(x.payment)) + (x.by ? ' • ' + esc(x.by) : '') +
        (x.corrects ? ' • تصحيح لـ ' + esc(x.correctionOf || '') : '') +
        (bal != null ? ' • الرصيد ' + money(bal) : '') + (x.voided && x.voidReason ? ' • ' + esc(x.voidReason) : '') + '</span></div>' +
        '<div class="amt" style="color:' + (x.voided ? 'var(--muted)' : x.kind === 'in' ? '#2E9E63' : '#C44A3A') + ';text-decoration:' + (x.voided ? 'line-through' : 'none') + '">' + (x.kind === 'in' ? '+' : '-') + money(x.amount) + '</div>' +
        '<button class="mini" data-vprint="' + esc(x.id) + '">' + IC.print + '</button>' +
        (x.voided ? '' : '<button class="mini" data-vedit="' + esc(x.id) + '">' + IC.edit + '</button>') +
        (x.voided || !P.can('deleteInvoice') ? '' : '<button class="mini red" data-vvoid="' + esc(x.id) + '">' + IC.trash + '</button>') + '</div>';
    }).join('');
    html += '</div>';
    return html;
  }

  function viewMore() {
    var groups = [
      ['البيع', [
        ['#/pos', IC.cart, 'فاتورة بيع'],
        ['#/quotes', IC.tag, 'عروض الأسعار']
      ]],
      ['المشتريات والموردين', [
        ['#/buy', IC.truck, 'شراء بضاعة'],
        ['#/suppliers', IC.truck, 'الموردين']
      ]],
      ['المخزون', [
        ['#/inventory', IC.box, 'المخزون والأصناف'],
        ['#/count', IC.box, 'جرد المخزون'],
        ['#/prices', IC.edit, 'تعديل أسعار المنتجات'],
        ['#/brands', IC.tag, 'الماركات'],
        ['#/damaged', IC.trash, 'المنتجات التالفة'],
        ['#/import', IC.upload, 'استيراد منتجات من Excel'],
        ['#/display', IC.grid, 'شاشة عرض الأسعار']
      ]],
      ['العملاء', [
        ['#/customers', HOME_ICONS.user, 'العملاء وحساباتهم'],
        ['#/transfer', HOME_ICONS.returns, 'التحويل بين العملاء']
      ]],
      ['المصروفات', [
        ['#/expenses', IC.ticket, 'المصاريف']
      ]],
      ['الخزينة', [
        ['#/vouchers', IC.doc, 'المقبوضات والمدفوعات'],
        ['#/ledger', IC.doc, 'دفتر اليومية']
      ]],
      ['التقارير والحسابات', [
        ['#/income', IC.chart, 'قائمة الدخل'],
        ['#/trial', IC.chart, 'ميزان المراجعة'],
        ['#/aging', IC.chart, 'أعمار الديون'],
        ['#/changelog', IC.doc, 'سجل التغييرات'],
        ['#/reports', IC.chart, 'التقارير'],
        ['#/ledger', IC.doc, 'الدفاتر والقوائم'],
        ['#/assistant', IC.info, 'المساعد — اطلب إيه ووقف فلوسك فين'],
        ['#/yearclose', IC.clock, 'الإقفال السنوي'],
        ['#/opening', IC.doc, 'الأرصدة الافتتاحية']
      ]],
      ['الموظفين والرواتب', [
        ['#/employees', IC.users, 'الموظفين'],
        ['#/payroll', IC.calculator, 'مسير الرواتب']
      ]],
      ['النظام', [
        ['#/backups', IC.download, 'النسخ الاحتياطية'],
        ['#/sync', IC.cloud, 'المزامنة مع الكمبيوتر'],
        ['#/printers', IC.print, 'الطابعات'],
        ['#/update', IC.download, 'تحديث البرنامج'],
        ['#/settings', IC.gear, 'الإعدادات'],
        ['#/users', IC.shield, 'المستخدمين والصلاحيات'],
        ['#/login', IC.pin, P.isManager() ? 'حساب المدير — الجلسة مفتوحة' : 'دخول المدير']
      ]]
    ];
    var html = topbar() + '<div class="mg">';
    groups.forEach(function (g) {
      html += '<div class="mg-h">' + esc(g[0]) + '</div><div class="mg-list">' +
        g[1].map(function (r) {
          return '<button type="button" class="mrow" data-go="' + r[0] + '">' + r[1] + '<span>' + esc(r[2]) + '</span></button>';
        }).join('') + '</div>';
    });
    html += '<div class="mg-list"><button type="button" class="mrow gold" data-go="#/help">' + IC.help + '<span>الدليل والتعليمات</span></button></div>';
    html += '<div class="foot">سوفت دريمز • بيشتغل من غير نت</div>' +
      '<div style="text-align:center;margin:10px 0 26px;font-size:13px;font-weight:800;color:var(--ink);letter-spacing:.2px">النسخة ' +
      esc(String((P.buildVer && P.buildVer.name) || '')) + ' <span dir="ltr" style="unicode-bidi:isolate;color:var(--muted)">(' + esc(String((P.buildVer && P.buildVer.code) || '')) + ')</span></div></div>';
    return html;
  }

  function viewSettings() {
    if (!P.can('settings')) return topbar() + lockCard('إعدادات المتجر والطابعات للمدير.');
    var s = S.settings;
    var html = head('الإعدادات', 'بيانات المتجر والطباعة والنسخة الاحتياطية');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="field"><label class="chk-row"><input autocomplete="off" id="sAppLock" type="checkbox" '+(s.requireAppLock===true?'checked':'')+'><span>اطلب تسجيل الدخول عند فتح البرنامج</span></label><div class="hint">الاختيار مش مفعّل افتراضيًا. البرنامج بيفتح على الشاشة الرئيسية من غير تسجيل دخول. لو فعّلته، البرنامج يفتح برقم المالك السري من غير نت، أو بحساب المدير بالنت.</div></div>';
    html += '<div class="field"><label class="chk-row"><input autocomplete="off" id="sManagerGate" type="checkbox" '+(s.managerGate===true?'checked':'')+'><span>صلاحيات المدير</span></label><div class="hint">مقفولة افتراضيًا، وكل الإجراءات بتفتح على طول. لو فعّلتها، الشاشات اللي محتاجة صلاحية مدير هتطلب دخول مدير — بالرقم السري أوف لاين أو بالإيميل بالنت.</div></div>';
    var pinOn = P.hasPin ? P.hasPin() : false;
    html += '<div class="card" style="margin-top:4px;padding:12px">' +
      '<div style="font-size:13px;font-weight:800">رقم المالك السري (من غير نت)</div>' +
      '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:3px">بيفتح البرنامج وصلاحيات المدير من غير أي نت. بيتخزن مشفّر على الجهاز مش نص، وبعد ٥ محاولات غلط بيتقفل، والوقت بيطول كل مرة.</div>' +
      '<div style="font-size:12px;font-weight:800;color:#8E3327;margin-top:7px;padding:8px 10px;background:#FBE9E7;border:1px solid #E9BDB5;border-radius:10px">لو نسيت الرقم ومفيش نت، مفيش طريقة ترجّع بيها الدفاتر غير مسح بيانات التطبيق — والدفاتر تروح معاه. خد نسخة احتياطية برة الموبايل قبل ما تظبطه.</div>' +
      (pinOn
        ? '<div style="font-size:12px;font-weight:800;color:#2E7D5B;margin-top:8px">الرقم متظبط ✓</div>' +
          '<div class="grid2" style="margin-top:8px"><div class="field" style="margin:0"><label>الرقم الحالي</label><input id="pinOld" type="password" inputmode="numeric" autocomplete="off" maxlength="8"></div>' +
          '<div class="field" style="margin:0"><label>الرقم الجديد</label><input id="pinNew" type="password" inputmode="numeric" autocomplete="off" maxlength="8"></div></div>' +
          '<div class="field" style="margin-top:6px"><label>تأكيد الجديد</label><input id="pinNew2" type="password" inputmode="numeric" autocomplete="off" maxlength="8"></div>' +
          '<div class="grid2"><button class="btn btn-ghost" data-act="savepin">غيّر الرقم</button><button class="btn btn-danger" data-act="clearpin">شيل الرقم</button></div>'
        : '<div class="grid2" style="margin-top:8px"><div class="field" style="margin:0"><label>رقم سري (٤-٨ أرقام)</label><input id="pinNew" type="password" inputmode="numeric" autocomplete="off" maxlength="8"></div>' +
          '<div class="field" style="margin:0"><label>تأكيد الرقم</label><input id="pinNew2" type="password" inputmode="numeric" autocomplete="off" maxlength="8"></div></div>' +
          '<button class="btn btn-gold btn-block" style="margin-top:8px" data-act="savepin">حفظ الرقم</button>') +
      '</div>';
    html += '<div class="field"><label>اسم المتجر</label><input autocomplete="off" id="sName" value="' + esc(s.shopName) + '"></div>';
    html += '<div class="grid2"><div class="field"><label>تليفون</label><input autocomplete="off" id="sPhone" value="' + esc(s.phone) + '"></div>' +
      '<div class="field"><label>العملة</label><input autocomplete="off" id="sCur" value="' + esc(s.currency) + '"></div></div>';
    html += '<div class="field"><label>العنوان</label><input autocomplete="off" id="sAddr" value="' + esc(s.address) + '"></div>';
    html += '<div class="field"><label>الرقم الضريبي (اختياري)</label><input autocomplete="off" id="sTaxNo" value="' + esc(s.taxNo || '') + '"></div>';
    html += '<div class="field"><label>لوجو المتجر (على الفواتير وعروض الأسعار)</label>' +
      '<div style="display:flex;align-items:center;gap:12px"><img src="' + (s.logo && P.imgSrc(s.logo) ? P.imgSrc(s.logo) : 'logo-256.webp') + '" style="width:64px;height:64px;border-radius:50%;object-fit:cover;border:1px solid var(--line)">' +
      '<button class="btn btn-ghost" style="flex:1" data-act="setlogo">تغيير اللوجو</button></div></div>';
    html += '<div class="field"><label>عرض السعر ساري (أيام)</label><input autocomplete="off" id="sQuoteDays" type="text" inputmode="decimal" dir="ltr" inputmode="numeric" value="' + esc(s.quoteDays || 7) + '"></div>';
    html += '<div class="field"><label>كلام أسفل الفاتورة والعرض</label><textarea id="sFooter" rows="3" placeholder="شكرًا لتعاملكم • للاستفسار 01xxxxxxxxx • الاستبدال خلال 14 يوم">' + esc(s.footer || '') + '</textarea>' +
      '<div class="hint">بيتطبع في آخر كل فاتورة وعرض سعر.</div></div>';
    html += '<div class="grid2"><div class="field"><label>نسبة الضريبة %</label><input autocomplete="off" id="sTax" type="text" inputmode="decimal" dir="ltr" value="' + esc(s.taxPct) + '"></div>' +
      '</div>';
    html += '<div class="sect-head" style="padding:12px 0 6px"><h2><i></i>الألوان</h2></div>';
    html += '<div class="set-grid">' + THEMES.map(function (t) {
      return '<button class="set-card ' + ((s.theme || 'navy') === t[0] ? 'on' : '') + '" data-theme-pick="' + t[0] + '">' +
        '<div class="set-dots">' + t[2].map(function (c) { return '<i style="background:' + c + '"></i>'; }).join('') + '</div>' +
        '<div class="set-name">' + t[1] + (((s.theme || 'navy') === t[0]) ? '<em>✓</em>' : '') + '</div></button>';
    }).join('') + '</div>';
    html += '<div class="sect-head" style="padding:8px 0 6px"><h2><i></i>الخط</h2></div>' +
      FONTS.map(function (f) {
        return '<button class="font-row ' + ((s.font || 'cairo') === f[0] ? 'on' : '') + '" data-font-pick="' + f[0] + '"><b style="font-family:' + f[2] + '">سوفت دريمز</b><span>' + f[1] + (((s.font || 'cairo') === f[0]) ? ' ✓' : '') + '</span></button>';
      }).join('');
    html += '<div class="sect-head" style="padding:8px 0 6px"><h2><i></i>شكل الفاتورة</h2></div>';
    var invF = s.invFont || 'cairo', invS = num(s.invScale) || 1, invH = s.invHead || '#1B3A6B', invA = s.invAccent || '#1B3A6B';
    html += '<div class="note">الخط والألوان بتتطبق على A4 والمعاينة والـPDF. الطابعة الحرارية أبيض وأسود، فالألوان مش هتطلع عليها؛ الخط بس هو اللي بيتطبق لأن الفاتورة بتترسم صورة.</div>';
    html += '<div style="font-size:12px;font-weight:800;margin-top:8px">الخط</div><div class="inv-row">' +
      [['cairo', 'Cairo'], ['tajawal', 'Tajawal'], ['almarai', 'Almarai']].map(function (f) {
        return '<button type="button" class="inv-btn' + (invF === f[0] ? ' on' : '') + '" data-invfont="' + f[0] + '" style="font-family:' + f[1] + '">' + f[1] + '</button>';
      }).join('') + '</div>';
    html += '<div style="font-size:12px;font-weight:800;margin-top:10px">حجم الخط</div><div class="inv-row">' +
      [[0.9, 'صغير'], [1, 'عادي'], [1.15, 'كبير'], [1.3, 'أكبر']].map(function (x) {
        return '<button type="button" class="inv-btn' + (Math.abs(invS - x[0]) < 0.01 ? ' on' : '') + '" data-invscale="' + x[0] + '">' + x[1] + '</button>';
      }).join('') + '</div>';
    var pal = [['#1B3A6B', 'كحلي'], ['#8A6A22', 'ذهبي'], ['#1F1F1F', 'أسود'], ['#1F7A4C', 'أخضر'], ['#8E3327', 'نبيتي']];
    html += '<div style="font-size:12px;font-weight:800;margin-top:10px">لون العناوين</div><div class="inv-row">' +
      pal.map(function (c2) { return '<button type="button" class="inv-swatch' + (invH === c2[0] ? ' on' : '') + '" data-invhead="' + c2[0] + '" title="' + c2[1] + '" style="background:' + c2[0] + '"></button>'; }).join('') + '</div>';
    html += '<div style="font-size:12px;font-weight:800;margin-top:10px">لون الإجمالي والرصيد</div><div class="inv-row">' +
      pal.map(function (c2) { return '<button type="button" class="inv-swatch' + (invA === c2[0] ? ' on' : '') + '" data-invacc="' + c2[0] + '" title="' + c2[1] + '" style="background:' + c2[0] + '"></button>'; }).join('') + '</div>';
    html += '<button class="btn btn-ghost btn-block" style="margin-top:10px" data-go="#/preview' + (S.sales.length ? '/' + S.sales[S.sales.length - 1].id : '') + '">شوف الشكل في المعاينة</button>';
    html += '<div class="sect-head" style="padding:8px 0 6px"><h2><i></i>مقاس ورق الفاتورة</h2></div>';
    var curPaper = P.paperKey(s.invoicePaper || 'a4');
    html += '<div class="paper-picks">' + [['58', '58 مم', 'حراري ضيق'], ['80', '80 مم', 'حراري'], ['a4', 'A4', 'ورق عادي']].map(function (x) {
      return '<button type="button" class="paper-pick' + (curPaper === x[0] ? ' on' : '') + '" data-paper-set="' + x[0] + '">' +
        '<b>' + x[1] + '</b><i>' + x[2] + '</i></button>';
    }).join('') + '</div>';
    html += '<div class="note">التلاتة تخطيطات مختلفة مش مقاس واحد مضغوط. اختار المقاس وبص عليه قبل ما تطبع.</div>';
    html += '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-go="#/preview' + (S.sales.length ? '/' + S.sales[S.sales.length - 1].id : '') + '">معاينة الفاتورة بالمقاس ده</button>';
    html += '<div class="sect" style="padding:16px 0 4px">' + sectHead('أرقام التحصيل الإلكتروني', '') + '</div>';
    html += '<div class="note">اكتب رقم المحفظة أو الحساب اللي العميل يحوّل عليه. الرقم ده بيتطبع على الفاتورة وسند القبض.</div>';
    P.payMethods().forEach(function (m) {
      if (m.id === 'cash' || m.id === 'credit') return;
      html += '<div class="field" style="margin-top:8px"><label>' + esc(m.name) + '</label>' +
        '<input autocomplete="off" id="pm_' + esc(m.id) + '" value="' + esc(m.wallet || '') + '" inputmode="tel" placeholder="01xxxxxxxxx أو رقم الحساب"></div>';
    });
    html += '<div class="grid2" style="margin-top:10px"><div class="field"><label>نسخ الفاتورة المطبوعة</label><input autocomplete="off" id="sCopies" type="text" inputmode="decimal" dir="ltr" inputmode="numeric" value="' + esc(s.invoiceCopies || 2) + '"><div class="hint">2 = نسخة للعميل ونسخة للمحل مع بعض.</div></div></div>';
    /* 119: اللي بيطلع في الفاتورة — مفتاح واحد لكل حاجة، بيأثر على A4 والحراري والـPDF */
    html += '<div class="sect-head" style="padding:12px 0 6px"><h2><i></i>اللي يطلع في الفاتورة</h2></div>';
    html += '<div class="note">المفاتيح دي بتتحكم في A4 والحراري والـPDF من نفس المكان. اللي تقفله مش هيطلع في أي واحد فيهم.</div>';
    [['invShowCustName', 'اسم العميل', 1], ['invShowCustPhone', 'تليفون العميل', 1], ['invShowPrevBal', 'الرصيد السابق', 1],
     ['invShowItemNo', 'رقم/موديل الصنف', 1], ['invShowExpiry', 'تاريخ الصلاحية', 0], ['invShowDesc', 'وصف الصنف', 0],
     ['invShowImage', 'صورة الصنف (A4 بس)', 0], ['invCut', 'قص الورق بعد الطباعة', 1], ['invDrawer', 'فتح درج النقدية', 0]
    ].map(function (x) {
      var vv = s[x[0]];
      var on = (vv === undefined || vv === null || vv === '') ? !!x[2] : (vv === 1 || vv === '1' || vv === true);
      html += '<div class="field"><label class="chk-row"><input autocomplete="off" id="' + x[0] + '" type="checkbox" ' + (on ? 'checked' : '') + '><span>' + x[1] + '</span></label></div>';
    }).join('');
    html += '<div class="field"><label>هامش الورقة (مم)</label><input autocomplete="off" id="sInvMargin" type="text" inputmode="decimal" dir="ltr" value="' + esc(num(s.invMarginMm) || 10) + '"><div class="hint">رقم واحد بيظبط الورقة المطبوعة والـPDF اللي بيتبعت على واتساب. من 5 لـ25.</div></div>';
    html += '<div class="sect-head" style="padding:12px 0 6px"><h2><i></i>البحث بالصوت</h2></div>';
    html += '<div class="note">الكلام بيتحول لنص من خدمة كلاودفلير (Cloudflare Workers AI). الأوديو بس اللي بيطلع، والنص بيرجع، ومطابقة أسماء الأصناف بتحصل جوه الموبايل — كتالوج المتجر ما بيطلعش لأي مكان.</div>';
    html += '<div class="field"><label>رابط خدمة الصوت</label>' +
      '<input autocomplete="off" id="sSttUrl" dir="ltr" value="' + esc(s.sttUrl || '') + '" placeholder="https://example.workers.dev/stt">' +
      '<div class="hint">رابط الوسيط اللي على السيرفر. مفيش أي مفتاح حساب على الموبايل. لو سبته فاضي، زر الميكروفون هيقول إن الخدمة مش متظبطة.</div></div>';
    html += '<div class="field"><label>مفتاح الجهاز</label>' +
      '<input autocomplete="off" id="sSttTok" dir="ltr" type="password" value="' + esc(s.sttToken || '') + '" placeholder="token">' +
      '<div class="hint">مفتاح خاص بالجهاز ده، بيتحفظ مشفّر على الموبايل. من غيره الرابط لوحده ما ينفعش حد يستخدمه.</div></div>';
    html += '<div style="display:flex;gap:8px;align-items:center">' +
      '<button class="btn btn-ghost" style="flex:1" data-act="stttest">اختبر الخدمة</button>' +
      '<span style="font-size:11.5px;color:var(--muted);font-weight:700">' + (String(s.sttUrl || '').trim() ? 'متظبطة ✓' : 'مش متظبطة') + '</span></div>';
    html += '<div class="sect-head" style="padding:12px 0 6px"><h2><i></i>كلمة سر النسخ الاحتياطي</h2></div>';
    html += '<div class="note">كل نسخة جديدة وكل ملف بتصدّره بيتقفل بكلمة السر دي. من غير كلمة السر محدش يفتحهم، ولا حتى انت لو نسيت الكلمة. سيبها فاضية واختر كلمة انت فاكرها.</div>';
    html += '<div class="field"><label>كلمة سر النسخ الاحتياطي</label>' +
      '<input id="sBkPass" type="password" autocomplete="new-password" placeholder="سيبها فاضية لو مش هتغيّرها">' +
      '<div class="hint">كلمة السر الجديدة للنسخ الجديدة. احتفظ بالكلمة القديمة للنسخ اللي عندك.</div></div>';
    html += '<div class="sect-head" style="padding:14px 0 6px"><h2><i></i>عن البرنامج</h2></div>';
    html += '<div class="card" style="text-align:center;padding:14px"><b style="font-size:14px">سوفت دريمز للحسابات</b>' +
      '<div style="font-size:12px;color:var(--muted);font-weight:700;margin-top:3px">نظام حسابات ومبيعات</div>' +
      '<div style="font-size:11.5px;color:var(--muted);font-weight:700;margin-top:6px">النسخة <span dir="ltr">' + esc(P.ver.name) + '</span></div>' +
      '<div style="font-size:11px;color:var(--muted);font-weight:700;margin-top:2px">كود البناء <span dir="ltr">' + esc(String(P.ver.code)) + '</span></div>' +
      '<div style="font-size:11px;color:var(--muted);font-weight:700;margin-top:4px">الفاتورة بتطلع باسم المتجر المسجل فوق، مش باسم البرنامج.</div></div>';
    html += '<div class="sect"><div class="sect-head"><h2><i></i>حسابات فرعية للمصروفات</h2></div>' +
      '<div class="card"><div class="hint" style="margin-bottom:6px">تقدر تفتح بند تحت المصروفات زي «إيجار» أو «كهربا» وتحط عليه المصاريف لوحده.</div>' +
      (P.subAccounts().length ? P.subAccounts().map(function (s2) {
        return '<div style="display:flex;justify-content:space-between;align-items:center;font-size:12.5px;padding:6px 0;border-bottom:1px dotted var(--line)"><span>' + esc(s2.name) + ' <span style="color:#8A94A6">(' + esc(P.accountName(s2.parent)) + ')</span></span><button type="button" class="mini red" data-delsub="' + esc(s2.code) + '">×</button></div>';
      }).join('') : '<div class="hint">مفيش حسابات فرعية.</div>') +
      '<div class="grid2" style="margin-top:8px"><div class="field" style="margin:0"><label>اسم الحساب</label><input autocomplete="off" id="saName" placeholder="مثال: إيجار"></div>' +
      '<div class="field" style="margin:0"><label>تحت</label><select id="saParent">' + P.ACCOUNTS.filter(function (a) { return a.type === 'expense' && a.code !== '5000'; }).map(function (a) { return '<option value="' + esc(a.code) + '">' + esc(a.name) + '</option>'; }).join('') + '</select></div></div>' +
      '<button class="btn btn-ghost btn-block" style="margin-top:8px" data-act="addsub">أضف حساب فرعي</button></div></div>';
    html += '<button class="btn btn-gold btn-block" style="margin-top:12px" data-act="savesettings">حفظ الإعدادات</button>';
    html += '<div style="height:14px"></div><button class="btn btn-ghost btn-block" data-go="#/printers">إدارة الطابعات</button>';
    html += '<div style="height:10px"></div><button class="btn btn-ghost btn-block" data-go="#/backups">النسخ الاحتياطية التلقائية</button>';
    html += '<div style="height:10px"></div><button class="btn btn-ghost btn-block" data-act="export">تصدير نسخة احتياطية</button>';
    html += '<div style="height:10px"></div><button class="btn btn-ghost btn-block" data-act="import">استيراد نسخة</button>';
    html += '<div style="height:10px"></div><button class="btn btn-danger btn-block" data-act="wipe">مسح كل البيانات</button>';
    html += '</div>';
    return html;
  }

  function viewPrinters() {
    if (!P.can('printers')) return topbar() + lockCard('إعداد الطابعات للمدير.');
    var s = S.settings, ps = s.printers || [];
    var papers = [['a4', 'A4'], ['80', 'حراري 80mm'], ['58', 'حراري 58mm'], ['58x40', 'ملصق 58×40'], ['40x30', 'ملصق 40×30']];
    var kinds = [['invoice', 'فواتير'], ['label', 'ملصقات باركود'], ['both', 'الاتنين']];
    var conns = [['bluetooth', 'بلوتوث'], ['usb', 'USB'], ['network', 'شبكة']];
    var html = head('الطابعات', 'ضيف كل طابعة عندك وحدد مقاس ورقها');
    html += '<div style="padding:14px 16px 30px">';
    html += '<div class="note">الطابعة الحرارية بتطبع على طول من غير شاشة أندرويد — بلوتوث أو USB أو شبكة، حسب اللي مختاره في بطاقة الطابعة. ورق A4 بيطلع من شاشة طباعة أندرويد.</div>';
    if (!ps.length) html += '<div class="empty" style="padding:18px"><h3>مفيش طابعات مضافة</h3><p>ضيف طابعة الملصقات وطابعة الفواتير.</p></div>';
    ps.forEach(function (p, i) {
      html += '<div class="card" style="margin-top:10px"><div style="display:flex;align-items:center;gap:8px">' +
        '<b style="flex:1;font-size:14px">' + esc(p.name) + '</b>' +
        '<button class="mini" data-pedit="' + i + '">' + IC.edit + '</button>' +
        '<button class="mini red" data-pdel="' + i + '">' + IC.trash + '</button></div>' +
        '<div style="font-size:11.5px;color:var(--muted);margin-top:4px">' +
        esc(p.model || 'بدون موديل') + ' • ' + (p.conn === 'usb' ? 'USB' : p.conn === 'network' ? 'شبكة' : 'بلوتوث') +
        ' • ' + (p.kind === 'label' ? 'ملصقات' : p.kind === 'both' ? 'الاتنين' : 'فواتير') +
        ' • ورق ' + esc((papers.filter(function (x) { return x[0] === p.paper; })[0] || ['', p.paper])[1]) + '</div></div>';
    });
    html += '<div style="height:14px"></div><button class="btn btn-gold btn-block" data-act="addprinter">' + IC.plus + ' ضيف طابعة</button>';
    /* ESC/POS over Bluetooth: no Android print dialog, straight to the printer */
    var btDevs=[], btState='unavailable';
    try{if(window.Android&&window.Android.btStatus)btState=window.Android.btStatus();}catch(e){}
    try { if (window.Android && window.Android.btDevices) btDevs = JSON.parse(window.Android.btDevices() || '[]'); } catch (e) { btDevs = []; }
    html += '<div class="card" style="margin-top:16px"><b style="font-size:13.5px">طباعة مباشرة على طابعة بلوتوث</b>' +
      '<div class="note" style="margin-top:6px">من غير شاشة طباعة أندرويد: التطبيق بيبعت الفاتورة للطابعة الحرارية على طول. لازم الطابعة تكون مقترنة بالموبايل من إعدادات البلوتوث الأول.</div>' +
      '<div class="field" style="margin-top:8px"><label>الطابعة</label><select id="btDev"><option value="">مش شغالة</option>' +
      btDevs.map(function (d) { return '<option value="' + esc(d.address) + '"' + (s.btAddress === d.address ? ' selected' : '') + '>' + esc(d.name) + '</option>'; }).join('') +
      '</select></div>' +
      (btDevs.length?'':'<div class="note" style="margin-top:6px">'+({permission:'محتاج إذن الأجهزة القريبة عشان يعرض الطابعات.',off:'البلوتوث مقفول. افتحه الأول.',unpaired:'مفيش طابعات مقترنة. اقترن بالطابعة من إعدادات البلوتوث.',unavailable:'البلوتوث مش متاح هنا. تقدر تستخدم طباعة أندرويد.'}[btState]||'اقترن بالطابعة من إعدادات البلوتوث.')+'</div>')+'<button class="btn btn-ghost btn-block" style="margin-top:8px" data-act="btsetup">إعدادات البلوتوث</button>' +
      '<div style="display:flex;gap:8px;margin-top:10px"><button class="btn btn-ghost" style="flex:1" data-act="bttest">تجربة طباعة</button>' +
      '<button class="btn btn-gold" style="flex:1" data-act="btsave">حفظ</button></div></div>';
    if (ps.length) {
      html += '<div class="sect" style="padding:16px 0 0">' + sectHead('الافتراضي', '') + '</div>';
      html += '<div class="field"><label>طابعة الفواتير الافتراضية</label><select id="defInv"><option value="">تلقائي</option>' +
        ps.map(function (p) { return '<option value="' + esc(p.id) + '"' + (s.defInvoice === p.id ? ' selected' : '') + '>' + esc(p.name) + '</option>'; }).join('') + '</select></div>';
      html += '<div class="field"><label>طابعة الملصقات الافتراضية</label><select id="defLab"><option value="">تلقائي</option>' +
        ps.map(function (p) { return '<option value="' + esc(p.id) + '"' + (s.defLabel === p.id ? ' selected' : '') + '>' + esc(p.name) + '</option>'; }).join('') + '</select></div>';
      html += '<button class="btn btn-ghost btn-block" data-act="savedefaults">حفظ الافتراضي</button>';
    }
    html += '</div>';
    return html;
  }

  function printerSheet() {
    var s = S.settings, ps = s.printers || [];
    var papers = { a4: 'A4', '80': 'حراري 80', '58': 'حراري 58', '58x40': 'ملصق 58×40', '40x30': 'ملصق 40×30' };
    return '<div class="field"><label>الطابعة</label><select id="prSel">' +
      ps.map(function (p) { return '<option value="' + esc(p.id) + '"' + (s.defInvoice === p.id ? ' selected' : '') + '>' + esc(p.name) + ' — ' + (papers[p.paper] || p.paper) + '</option>'; }).join('') +
      '<option value="">طباعة النظام (A4)</option></select></div>';
  }

  function askPrinter(kind, cb) {
    var ps = S.settings.printers || [];
    if (!ps.length) { cb(null); return; }
    var def = P.defaultPrinter(kind);
    P.sheet({
      title: kind === 'label' ? 'طابعة الملصقات' : 'طابعة الفاتورة',
      text: 'اختار الطابعة اللي هتطبع عليها.',
      options: ps.map(function (p) {
        return { label: p.name + ' — ' + p.paper, fn: function () { cb(p.id); } };
      }).concat([{label:'طباعة أندرويد',fn:function(){cb('system');}}])
    });
  }

  /* ---------------- bindings ---------------- */
  function v(id) { var el = document.getElementById(id); return el ? el.value : ''; }

  /* عميل موجود، عميل جديد، وصنف جديد — كلهم من غير ما نسيب الفاتورة */
  function attachCustomer(name, phone) {
    /* مفيش رسالة تأكيد: الشريط اللي على الشاشة بيقول مين العميل */
    S.ui.customer = name || ''; S.ui.phone = phone || '';
    closeRawSheet(); render();
  }
  function pickCustomer() {
    var opts = [
      { label: 'عميل جديد', fn: openNewCustomer },
      { label: 'بحث عن عميل موجود', fn: openCustomerSearch }
    ];
    if (String(S.ui.customer || '').trim()) {
      opts.unshift({ label: 'تعديل بيانات العميل: ' + S.ui.customer, fn: function () { editCurrentCustomer(); } });
    }
    P.sheet({ title: 'العميل', text: String(S.ui.customer || '').trim() ? ('العميل الحالي على الفاتورة: ' + S.ui.customer) : 'عميل جديد ولا بتدوّر على عميل موجود؟', options: opts });
  }
  /* تعديل بيانات العميل اللي على الفاتورة (اسم/تليفون) */
  function editCurrentCustomer() {
    var name = String(S.ui.customer || '').trim(), phone = String(S.ui.phone || '').trim();
    rawSheet('<div class="sheet"><h3>بيانات العميل</h3>' +
      '<div class="field"><label for="ecName">اسم العميل</label><input id="ecName" autocomplete="off" value="' + esc(name) + '"></div>' +
      '<div class="field"><label for="ecPhone">تليفونه</label><input id="ecPhone" type="tel" autocomplete="off" inputmode="tel" value="' + esc(phone) + '"></div>' +
      '<button type="button" class="btn btn-gold btn-block" id="ecSave">حفظ التعديل</button>' +
      '<button type="button" class="btn btn-ghost btn-block" id="sheetCancel" style="margin-top:8px">إلغاء</button></div>');
    var save = document.getElementById('ecSave');
    if (save) save.addEventListener('click', function () {
      var n2 = String(v('ecName') || '').trim(), p2 = String(v('ecPhone') || '').trim();
      if (!n2) { P.toast('اكتب اسم العميل'); return; }
      var found = (S.customers || []).filter(function (c) { return String(c.name || '').trim() === name; })[0];
      if (found) { found.name = n2; found.phone = p2; P.save(['customers']); }
      S.ui.customer = n2; S.ui.phone = p2;
      closeRawSheet(); render(); P.toast('بيانات العميل اتعدلت');
    });
  }
  function openCustomerSearch() {
    var all = (S.customers || []).slice();
    rawSheet('<div class="sheet"><h3>بحث عن عميل</h3>' +
      '<div class="field"><label for="custQ">اسم أو تليفون</label>' +
      '<input id="custQ" autocomplete="off" autocorrect="off" spellcheck="false" data-form-type="other" placeholder="اكتب حرف من الاسم أو رقم التليفون"></div>' +
      '<div id="custRows" style="max-height:46vh;overflow:auto"></div>' +
      '<button type="button" class="btn btn-ghost btn-block" id="sheetCancel" style="margin-top:8px">إلغاء</button></div>');
    var box = document.getElementById('custRows'), tmr = 0, SHOWN = [];
    /* 119: نفس فكرة شاشة الأصناف — 60 صف بس، ومستمع واحد على الحاوية بدل مستمع لكل صف */
    function paint() {
      var q = String(v('custQ') || '').trim().toLowerCase();
      var rows = all.filter(function (c) {
        if (!q) return true;
        return String(c.name || '').toLowerCase().indexOf(q) >= 0 || String(c.phone || '').indexOf(q) >= 0;
      }).slice(0, 60);
      SHOWN = rows;
      if (!box) return;
      box.innerHTML = rows.length ? rows.map(function (c) {
        var owed = P.customerOwed(c.id);
        return '<button type="button" class="opt" data-cpick="' + esc(c.id) + '"><span>' + esc(c.name || '') + '</span>' +
          '<span class="opt-sub">' + (c.phone ? esc(c.phone) : 'بدون تليفون') + (owed > 0 ? ' • عليه ' + money(owed) : '') + '</span></button>';
      }).join('') : '<div class="note">مفيش عميل بالاسم أو الرقم ده. ارجع واختار «عميل جديد» وتسجله.</div>';
    }
    if (box) box.addEventListener('click', function (e) {
      var b = e.target && e.target.closest ? e.target.closest('[data-cpick]') : null;
      if (!b) return;
      var id = b.getAttribute('data-cpick');
      var c2 = SHOWN.filter(function (x) { return x.id === id; })[0];
      if (c2) attachCustomer(c2.name, c2.phone);
    });
    var inp = document.getElementById('custQ');
    if (inp) inp.addEventListener('input', function () { clearTimeout(tmr); tmr = setTimeout(paint, 70); });
    var cancel = document.getElementById('sheetCancel');
    if (cancel) cancel.addEventListener('click', closeRawSheet);
    paint();
  }

  function voidSaleSheet(sid, keepReason) {
    var s = (S.sales || []).filter(function (x) { return x.id === sid; })[0];
    if (!s) return;
    if (s.voided) { P.toast('الفاتورة دي ملغاة'); return; }
    if (!P.can('voidDoc')) { P.guard('voidDoc'); return; }
    var cur = S.settings.currency || 'ج.م';
    var live = P.returnsOfSale(sid);
    var names = live.map(function (x) { return x.no; }).join('، ');
    var html = '';
    if (live.length) {
      html += '<div class="vnotice"><b>الفاتورة عليها ' + (live.length > 1 ? 'مرتجعات ' : 'مرتجع ') + esc(names) + '</b>' +
        '<span>المرتجع بيتلغى الأول بقيد عكسي، وبعدها تتلغى الفاتورة. الاتنين هيفضلوا في الدفتر.</span></div>';
      html += '<div class="vlist">' + live.map(function (x) {
        return '<div class="vrow"><div class="vinfo"><b>' + esc(x.no) + '</b><span>' + money(x.total) + ' ' + cur + ' • ' + P.fmtDate(x.date) + '</span></div>' +
          '<button class="vbtn" data-vr="' + esc(x.id) + '">' + IC.trash + ' الغِ المرتجع</button></div>';
      }).join('') + '</div>';
    }
    P.sheet({
      title: 'إلغاء الفاتورة ' + s.no,
      text: 'هتتسجل ملغية وترجع المخزون، ومش هتتحسب في التقارير. الفاتورة هتفضل في السجل ومش هتتمسح.',
      html: html,
      input: { label: 'سبب الإلغاء', value: keepReason == null ? '' : keepReason, type: 'text' },
      options: [{
        label: 'الغِ الفاتورة', kind: live.length ? 'muted' : '',
        fn: function (val) {
          if (live.length) { P.toast('الفاتورة عليها مرتجع ' + names + ' — الغِ المرتجع الأول'); return; }
          var res = P.voidSale(s.id, val);
          if (res && res.blocked) { P.toast(res.blocked); return; }
          if (!res) { P.toast('الفاتورة ما اتلغتش.'); return; }
          render(); P.toast('اتلغت ' + s.no + ' بقيد عكسي');
        }
      }],
      wire: function (el) {
        el.querySelectorAll('[data-vr]').forEach(function (b) {
          b.addEventListener('click', function (ev) {
            ev.preventDefault(); ev.stopPropagation();
            var rid = b.getAttribute('data-vr');
            var si = document.getElementById('sheetInput');
            var typed = si ? String(si.value || '') : '';
            var res = P.voidReturn(rid, typed.trim() || 'إلغاء المرتجع قبل إلغاء الفاتورة');
            if (res && res.blocked) { P.toast(res.blocked); return; }
            if (!res) { P.toast('المرتجع ما اتلغاش.'); return; }
            render();
            P.toast('اتلغى ' + res.no + ' — تقدر تلغي الفاتورة دلوقتي');
            voidSaleSheet(sid, typed);
          });
        });
      }
    });
  }
  function sheetNode() { return document.getElementById('sheet'); }
  function closeRawSheet() { var el = sheetNode(); if (!el) return; el.hidden = true; el.innerHTML = ''; el.onclick = null; }
  function rawSheet(html) {
    var el = sheetNode(); if (!el) return;
    el.innerHTML = html; el.hidden = false;
    el.onclick = function (e) { if (e.target === el) closeRawSheet(); };
    el.querySelectorAll('input,select,textarea').forEach(function (inp) {
      inp.addEventListener('focus', function () { setTimeout(function () { try { inp.scrollIntoView({ block: 'center' }); } catch (e) { } }, 220); });
    });
  }
  function sheetField(id, label, value, type, extra) {
    return '<div class="field"><label for="' + id + '">' + label + '</label><input id="' + id + '" type="' + (type || 'number') + '" inputmode="decimal" autocomplete="off" value="' + esc(value == null ? '' : String(value)) + '"' + (extra || '') + '></div>';
  }
  function cartProduct(id) {
    for (var k = 0; k < S.products.length; k++) if (S.products[k] && S.products[k].id === id) return S.products[k];
    return P.productById(id);
  }
  function openDatePicker() {
    var cur = S.ui.date || P.todayISO();
    var y0 = Number(cur.slice(0, 4)), m0 = Number(cur.slice(5, 7)) - 1;
    var today = P.todayISO();
    var MONTHS = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];
    var DAYS = ['س', 'ح', 'ن', 'ث', 'ر', 'خ', 'ج'];
    function grid(y, mo) {
      var first = new Date(y, mo, 1), offset = (first.getDay() + 1) % 7, dim = new Date(y, mo + 1, 0).getDate();
      var cells = '';
      for (var i = 0; i < offset; i++) cells += '<span class="cal-pad"></span>';
      for (var d = 1; d <= dim; d++) {
        var iso = y + '-' + String(mo + 1).padStart(2, '0') + '-' + String(d).padStart(2, '0');
        var cls = 'cal-day' + (iso === cur ? ' on' : '') + (iso === today ? ' today' : '') + (iso > today ? ' off' : '');
        cells += '<button type="button" class="' + cls + '" data-day="' + iso + '"' + (iso > today ? ' disabled' : '') + '>' + d + '</button>';
      }
      return '<div class="cal-head"><button type="button" class="mini" data-cal="prev" aria-label="الشهر اللي فات">' + IC.back + '</button>' +
        '<b>' + MONTHS[mo] + ' ' + y + '</b>' +
        '<button type="button" class="mini next" data-cal="next" aria-label="الشهر الجاي">' + IC.back + '</button></div>' +
        '<div class="cal-days">' + DAYS.map(function (x) { return '<span>' + x + '</span>'; }).join('') + '</div>' +
        '<div class="cal-grid">' + cells + '</div>';
    }
    function paint(y, mo) {
      rawSheet('<div class="sheet cal-sheet"><h3>تاريخ الفاتورة</h3>' + grid(y, mo) +
        '<div class="cal-foot"><button type="button" class="btn btn-ghost" id="calToday">النهاردة</button>' +
        '<button type="button" class="btn btn-ghost" id="calCancel">إلغاء</button></div></div>');
      var el = sheetNode(); if (!el) return;
      el.querySelectorAll('[data-day]').forEach(function (b) {
        b.addEventListener('click', function () {
          var iso = b.getAttribute('data-day');
          if (!iso || iso > P.todayISO()) { P.toast('مينفعش تاريخ جاي.'); return; }
          S.ui.date = iso; closeRawSheet(); render();
        });
      });
      var prev = el.querySelector('[data-cal="prev"]'), next = el.querySelector('[data-cal="next"]');
      if (prev) prev.addEventListener('click', function () { var mm = mo - 1, yy = y; if (mm < 0) { mm = 11; yy--; } paint(yy, mm); });
      if (next) next.addEventListener('click', function () { var mm = mo + 1, yy = y; if (mm > 11) { mm = 0; yy++; } paint(yy, mm); });
      var t = document.getElementById('calToday');
      if (t) t.addEventListener('click', function () { S.ui.date = P.todayISO(); closeRawSheet(); render(); });
      var cn = document.getElementById('calCancel');
      if (cn) cn.addEventListener('click', closeRawSheet);
    }
    paint(y0, m0);
  }

  /* اختيار صنف للفاتورة: كل الأصناف ظاهرة، بحث بالاسم أو الباركود، والضغط يضيف سطر بكمية 1
     ويرجع للفاتورة. نفس الشكل والرموز والألوان الموجودة، مفيش حاجة جديدة غير الصفوف. */
  function openProductPicker() {
    var tier = ['wholesale', 'level3'].includes(S.ui.tier) ? S.ui.tier : 'retail';
    var cur = S.settings.currency || 'ج.م';
    var all = S.products.filter(function (p) { return !p.hidden; }).slice();
    all.sort(function (a, b) { return String(a.name || '').localeCompare(String(b.name || ''), 'ar'); });
    rawSheet('<div class="sheet qs-sheet"><h3>اختيار صنف للفاتورة</h3>' +
      '<input id="pkQ" class="qs-input" placeholder="دوّر بالاسم أو الباركود" autocomplete="off" inputmode="search">' +
      '<div class="pk-count" id="pkCount"></div>' +
      '<div id="pkRes" class="qs-res"></div>' +
      '<div class="pk-foot"><button type="button" class="btn btn-ghost btn-block" id="sheetCancel">إلغاء</button></div></div>');
    var inp = document.getElementById('pkQ'), box = document.getElementById('pkRes'), cnt = document.getElementById('pkCount');
    if (!inp || !box) return;
    inp.focus();
    /* 119: الشيت بيفتح على طول وبيرسم 40 صف بس، والباقي بينزل وانت بتنزل.
       قبل كده كان بيرسم كل الأصناف مرة واحدة (8 آلاف صف) والموبايل كان بيقف. */
    var PAGE = 40, LIST = [], shown = 0, tmr = 0;
    function row(p) {
      var th = P.thumbSrc(p.image), av = P.qtyOf(p);
      return '<button type="button" class="opt pk-row' + (av > 0 ? '' : ' out') + '" data-pk="' + esc(p.id) + '">' +
        (th ? '<span class="rthumb"><img src="' + th + '" alt=""></span>' : '') +
        '<span class="pk-main"><b>' + esc(p.name) + '</b>' +
        '<i>' + (av > 0 ? 'متاح ' + P.fmtQty(av) : 'غير متوفر') + '</i></span>' +
        '<span class="pk-price">' + money(P.priceFor(p, tier)) + '<u>' + esc(cur) + '</u></span></button>';
    }
    function more() {
      if (shown >= LIST.length) return;
      var n = Math.min(shown + PAGE, LIST.length), h = '';
      for (var i = shown; i < n; i++) h += row(LIST[i]);
      shown = n;
      box.insertAdjacentHTML('beforeend', h);
    }
    function paint() {
      var q = inp.value.trim().toLowerCase();
      LIST = q ? P.searchProducts(q, 300) : all;
      if (cnt) cnt.textContent = q ? 'نتائج البحث · ' + LIST.length : 'كل الأصناف · ' + all.length;
      shown = 0;
      box.innerHTML = '';
      if (!LIST.length) { box.innerHTML = '<div class="sale-none">مفيش صنف بالاسم ده — جرّب جزء من الاسم أو الباركود.</div>'; return; }
      more();
    }
    inp.addEventListener('input', function () { clearTimeout(tmr); tmr = setTimeout(paint, 70); });
    box.addEventListener('scroll', function () { if (box.scrollTop + box.clientHeight >= box.scrollHeight - 240) more(); });
    box.addEventListener('click', function (e) {
      var b = e.target && e.target.closest ? e.target.closest('[data-pk]') : null;
      if (!b) return;
      var id = b.getAttribute('data-pk');
      closeRawSheet();
      var pp = cartProduct(id);
      if (pp && P.isDecimalUnit(pp.unit)) { weightPrompt(pp); return; }
      addToCart(id);
    });
    var cancel = document.getElementById('sheetCancel');
    if (cancel) cancel.addEventListener('click', closeRawSheet);
    paint();
  }

  function openQuickSearch() {
    var tier = ['wholesale', 'level3'].includes(S.ui.tier) ? S.ui.tier : 'retail';
    var cur = S.settings.currency || 'ج.م';
    rawSheet('<div class="sheet qs-sheet"><h3>بحث سريع</h3>' +
      '<input id="qsQ" class="qs-input" placeholder="اسم الصنف أو الباركود" autocomplete="off" inputmode="search">' +
      '<div id="qsRes" class="qs-res"></div>' +
      '<button type="button" class="btn btn-ghost btn-block" id="sheetCancel" style="margin-top:10px">إلغاء</button></div>');
    var inp = document.getElementById('qsQ'); if (!inp) return;
    inp.focus();
    function paint() {
      var q = inp.value.trim(), box = document.getElementById('qsRes'); if (!box) return;
      var list = q ? P.searchProducts(q, 20) : [];
      box.innerHTML = list.length ? list.map(function (p) {
        var av = P.qtyOf(p);
        return '<button type="button" class="opt" data-qs="' + esc(p.id) + '"><span>' + esc(p.name) + '</span>' +
          '<span class="opt-sub">' + money(P.priceFor(p, tier)) + ' ' + esc(cur) + ' • ' + (av > 0 ? 'متاح ' + P.fmtQty(av) : 'غير متوفر') + '</span></button>';
      }).join('') : '<div class="sale-none">' + (q ? 'مفيش صنف بالاسم ده — جرّب جزء من الاسم أو الباركود.' : 'اكتب اسم الصنف أو امسح الباركود.') + '</div>';
      box.querySelectorAll('[data-qs]').forEach(function (b) {
        b.addEventListener('click', function () {
          var id = b.getAttribute('data-qs');
          closeRawSheet();
          var pp = cartProduct(id);
          if (pp && P.isDecimalUnit(pp.unit)) { weightPrompt(pp); return; }
          addToCart(id);
        });
      });
    }
    inp.addEventListener('input', paint);
    paint();
    var cancel = document.getElementById('sheetCancel');
    if (cancel) cancel.addEventListener('click', closeRawSheet);
  }

  function openLineMenu(i) {
    var l = S.ui.cart[i]; if (!l) return;
    var prod = cartProduct(l.productId) || {};
    var slots = [];
    if (prod.price != null && Number(prod.price) > 0) slots.push({ k: 1, v: Number(prod.price) });
    if (Number(prod.price2) > 0) slots.push({ k: 2, v: Number(prod.price2) });
    if (Number(prod.price3) > 0) slots.push({ k: 3, v: Number(prod.price3) });
    /* لو التلات أسعار نفس الرقم، سطر واحد بس — مفيش تلات صفوف متطابقة */
    var seenV = {};
    slots = slots.filter(function (s) { if (seenV[s.v]) return false; seenV[s.v] = 1; return true; });
    var cur2 = S.settings.currency || 'ج.م';
    var slotHtml = slots.length ? slots.map(function (s) {
      return '<button type="button" class="opt" data-lmp="' + s.v + '"><span>تثبيت سعر البيع ' + s.k + '</span>' +
        '<span class="opt-sub">' + money(s.v) + ' ' + cur2 + '</span></button>';
    }).join('') : '';
    rawSheet('<div class="sheet line-sheet"><h3>' + esc(l.name) + '</h3>' + slotHtml +
      '<button type="button" class="opt" data-lm="line"><span>تعديل السطر</span><span class="opt-sub">السعر والكمية والخصم — على الفاتورة دي بس</span></button>' +

      '<button type="button" class="opt" data-lm="info"><span>تفاصيل الصنف</span><span class="opt-sub">الاسم والباركود والوحدة والأسعار — تتعدل وتتحفظ من هنا</span></button>' +

      '<button type="button" class="btn btn-ghost btn-block" id="sheetCancel">إلغاء</button></div>');
    var el = sheetNode();
    el.querySelectorAll('[data-lmp]').forEach(function (b) {
      b.addEventListener('click', function () {
        var v = Number(b.getAttribute('data-lmp')) || 0;
        l.price = v;
        closeRawSheet(); render();
        P.toast('سعر السطر بقى ' + money(v) + ' ' + cur2);
      });
    });
    el.querySelectorAll('[data-lm]').forEach(function (b) {
      b.addEventListener('click', function () {
        var k = b.getAttribute('data-lm');
        if (k === 'del') { closeRawSheet(); removeLine(i); return; }
        if (k === 'line') { openLineEdit(i); return; }
        if (k === 'prod') { openProductEdit(i); return; }
        if (k === 'info') { openProductInfo(i); return; }
      });
    });
    var cancel = document.getElementById('sheetCancel');
    if (cancel) cancel.addEventListener('click', closeRawSheet);
  }
  function removeLine(i) {
    var l = S.ui.cart[i]; if (!l) return;
    S.ui.cart.splice(i, 1);
    render();
    P.toast('اتشال ' + l.name + ' — الإجمالي بقى ' + money(P.cartTotals(S.ui.cart, S.ui.disc || 0).total) + ' ' + (S.settings.currency || 'ج.م'));
  }
  function openLineEdit(i) {
    var l = S.ui.cart[i]; if (!l) return;
    var cur = S.settings.currency || 'ج.م';
    rawSheet('<div class="sheet"><h3>تعديل السطر</h3><p>التعديل ده على الفاتورة دي بس. الصنف نفسه مش بيتغير.</p>' +
      sheetField('lePrice', 'سعر البيع', l.price) + sheetField('leQty', 'الكمية', l.qty) +
      sheetField('leDisc', 'خصم على السطر (مبلغ)', Number(l.disc) || 0) +
      '<div class="line-sum" id="leSum"></div>' +
      '<button type="button" class="btn btn-gold btn-block" id="leSave">حفظ السطر</button>' +
      '<button type="button" class="btn btn-ghost btn-block" id="leCancel" style="margin-top:8px">تراجع</button></div>');
    var g = function (id) { var e = document.getElementById(id); return e ? e.value : ''; };
    function paint() {
      var pr = Number(g('lePrice')) || 0, q = Number(g('leQty')) || 0, d = Number(g('leDisc')) || 0;
      var s = document.getElementById('leSum');
      if (s) s.textContent = 'إجمالي السطر: ' + money(pr * q - d) + ' ' + cur;
    }
    ['lePrice', 'leQty', 'leDisc'].forEach(function (id) { var e = document.getElementById(id); if (e) e.addEventListener('input', paint); });
    paint();
    document.getElementById('leSave').addEventListener('click', function () {
      var pr = g('lePrice').trim(), q = g('leQty').trim(), d = g('leDisc').trim();
      var pn = Number(pr), qn = Number(q), dn = d === '' ? 0 : Number(d);
      if (pr === '' || !isFinite(pn) || pn < 0) { P.toast('سعر السطر لازم يكون رقم.'); return; }
      if (q === '' || !isFinite(qn) || qn <= 0) { P.toast('الكمية لازم تكون أكبر من صفر.'); return; }
      if (!isFinite(dn) || dn < 0) { P.toast('الخصم لازم يكون صفر أو أكتر.'); return; }
      if (dn > pn * qn) { P.toast('الخصم أكبر من قيمة السطر.'); return; }
      l.price = pn; l.qty = qn; l.disc = dn;
      closeRawSheet(); render();
      P.toast('اتعدل السطر — الإجمالي بقى ' + money(P.cartTotals(S.ui.cart, S.ui.disc || 0).total) + ' ' + cur);
    });
    document.getElementById('leCancel').addEventListener('click', closeRawSheet);
  }
  function openProductEdit(i) {
    var l = S.ui.cart[i]; if (!l) return;
    var p = cartProduct(l.productId);
    if (!p) { P.toast('الصنف ده مش موجود في المخزن.'); return; }
    rawSheet('<div class="sheet"><h3>تعديل الصنف</h3><p>الحفظ هنا على الصنف نفسه — بيظهر في البحث والبيع الجاي. السطر اللي في الفاتورة دي مش بيتغير.</p>' +
      sheetField('peCost', 'سعر الشراء', p.cost) + sheetField('pePrice', 'سعر البيع الأساسي', p.price) +
      '<div class="field"><label for="peExp">تاريخ الصلاحية (اختياري)</label><input autocomplete="off" id="peExp" type="date" value="' + esc(p.expiryDate || '') + '"></div>' +
      '<div class="note" style="font-size:10.5px;margin-top:-4px">سيب تاريخ الصلاحية فاضي لو الصنف مش بتاع صلاحية.</div>' +
      '<button type="button" class="btn btn-gold btn-block" id="peSave">حفظ على الصنف</button>' +
      '<button type="button" class="btn btn-ghost btn-block" id="peCancel" style="margin-top:8px">تراجع</button></div>');
    var g = function (id) { var e = document.getElementById(id); return e ? e.value : ''; };
    document.getElementById('peSave').addEventListener('click', function () {
      var cs = g('peCost').trim(), ps = g('pePrice').trim(), ex = g('peExp').trim();
      var cn = cs === '' ? 0 : Number(cs), pn = Number(ps);
      if (cs !== '' && (!isFinite(cn) || cn < 0)) { P.toast('سعر الشراء لازم يكون رقم.'); return; }
      if (ps === '' || !isFinite(pn) || pn <= 0) { P.toast('سعر البيع الأساسي مطلوب.'); return; }
      if (ex && !/^\d{4}-\d{2}-\d{2}$/.test(ex)) { P.toast('تاريخ الصلاحية مش صحيح.'); return; }
      p.cost = cn; p.price = pn; p.expiryDate = ex || '';
      p.updatedAt = Date.now();
      P.save(['products']);
      if (P.touchProducts) P.touchProducts();
      closeRawSheet(); render();
      P.toast('اتحفظ على الصنف: ' + p.name + ' — سعر البيع ' + money(pn) + ' ' + (S.settings.currency || 'ج.م'));
    });
    document.getElementById('peCancel').addEventListener('click', closeRawSheet);
  }
  function openProductInfo(i) {
    var l = S.ui.cart[i]; if (!l) return;
    var p = cartProduct(l.productId);
    if (!p) { P.toast('الصنف ده مش موجود في المخزن.'); return; }
    var cur = S.settings.currency || 'ج.م';
    rawSheet('<div class="sheet"><h3>تفاصيل الصنف</h3>' +
      '<p>الكمية والسعر بيتعدلوا على الفاتورة دي. الاسم والصلاحية والباركود والوحدة وسعر الشراء على الصنف نفسه.</p>' +
      '<div style="display:flex;gap:8px">' + sheetField('piQty', 'الكمية (على الفاتورة دي)', l.qty) + sheetField('piLinePrice', 'سعر السطر (على الفاتورة دي)', l.price) + '</div>' +
      '<div class="field"><label for="piName">اسم الصنف</label><input id="piName" autocomplete="off" value="' + esc(p.name || '') + '"></div>' +
      '<div class="field"><label for="piBc">الباركود</label><input id="piBc" dir="ltr" autocomplete="off" inputmode="numeric" value="' + esc(p.barcode || '') + '"></div>' +
      '<div class="field"><label for="piUnit">الوحدة</label><input id="piUnit" autocomplete="off" value="' + esc(p.unit || 'قطعة') + '"></div>' +
      '<div class="field"><label for="piBrand">الماركة (اختياري)</label><input id="piBrand" autocomplete="off" list="brandOpts" value="' + esc(p.brand || '') + '" placeholder="مثال: بانوتكس"><datalist id="brandOpts">' + brandOptions(p.brand || '') + '</datalist><div class="note" style="font-size:10.5px;margin-top:-4px">سيبها فاضية لو الصنف من غير ماركة.</div></div>' +
      '<div style="display:flex;gap:8px">' + sheetField('piPrice', 'سعر البيع الأساسي للصنف', p.price) + sheetField('piCost', 'سعر الشراء', p.cost) + '</div>' +
      '<div class="field"><label for="piExp">تاريخ الصلاحية (اختياري)</label><input id="piExp" type="date" value="' + esc(p.expiryDate || '') + '"></div>' +
      '<div class="note" style="font-size:10.5px;margin-top:-4px">سيب تاريخ الصلاحية فاضي لو الصنف مش بتاع صلاحية.</div>' +
      '<div class="info-row"><span>المتاح في المخزن</span><b>' + P.fmtQty(P.qtyOf(p)) + '</b></div>' +
      '<div class="note" style="font-size:10.5px">الكمية المتاحة رقم بيتحسب من الفواتير — بيع أو شراء أو مرتجع. مفيش تعديل مباشر عليه من هنا.</div>' +
      '<button type="button" class="btn btn-gold btn-block" id="piSave">حفظ</button>' +
      '<button type="button" class="btn btn-ghost btn-block" id="sheetCancel" style="margin-top:8px">تراجع</button></div>');
    var g = function (id) { var e = document.getElementById(id); return e ? e.value : ''; };
    document.getElementById('piSave').addEventListener('click', function () {
      var name = String(g('piName') || '').trim();
      var bc = String(g('piBc') || '').trim();
      var unit = String(g('piUnit') || '').trim() || 'قطعة';
      var brand = String(g('piBrand') || '').trim();
      var ps = String(g('piPrice') || '').trim(), cs = String(g('piCost') || '').trim(), ex = String(g('piExp') || '').trim();
      var qs = String(g('piQty') || '').trim(), ls = String(g('piLinePrice') || '').trim();
      if (!name) { P.toast('اكتب اسم الصنف'); return; }
      var pn = Number(ps), cn = cs === '' ? 0 : Number(cs);
      var qn = Number(qs), ln = Number(ls);
      if (ps === '' || !isFinite(pn) || pn <= 0) { P.toast('سعر البيع الأساسي مطلوب واكبر من صفر'); return; }
      if (!isFinite(cn) || cn < 0) { P.toast('سعر الشراء لازم يكون رقم'); return; }
      if (qs === '' || !isFinite(qn) || qn <= 0) { P.toast('الكمية على الفاتورة لازم تكون اكبر من صفر'); return; }
      if (ls === '' || !isFinite(ln) || ln < 0) { P.toast('سعر السطر مش صح'); return; }
      if (ex && !/^\d{4}-\d{2}-\d{2}$/.test(ex)) { P.toast('تاريخ الصلاحية مش صحيح'); return; }
      if (bc) {
        var dup = (S.products || []).filter(function (x) { return x.id !== p.id && String(x.barcode || '') === bc; })[0];
        if (dup) { P.toast('الباركود ده مستخدم في صنف تاني: ' + dup.name); return; }
      }
      /* الفاتورة: الكمية والسعر على السطر */
      l.qty = qn; l.price = ln;
      /* الصنف: الاسم والباركود والوحدة وسعر البيع الأساسي وسعر الشراء والصلاحية */
      p.name = name; p.barcode = bc; p.unit = unit; p.price = pn; p.cost = cn; p.expiryDate = ex || '';
      if (brand) p.brand = brand; else delete p.brand;
      p.updatedAt = Date.now();
      P.save(['products']);
      if (P.touchProducts) P.touchProducts();
      if (l.name !== name) l.name = name;
      closeRawSheet(); render();
      P.toast('اتحفظ: ' + qn + ' × ' + money(ln) + ' = ' + money(qn * ln - (Number(l.disc) || 0)) + ' ' + cur);
    });
    document.getElementById('sheetCancel').addEventListener('click', closeRawSheet);
  }

  /* خصم على الفاتورة كلها: مبلغ أو نسبة، والنسبة بتتحول مبلغ على إجمالي السطور */
  function openDiscount() {
    var cur = S.settings.currency || 'ج.م';
    var t = P.cartTotals(S.ui.cart, 0);
    var curDisc = Number(S.ui.disc) || 0;
    var pctNow = t.sub > 0 ? Math.round(curDisc / t.sub * 1000) / 10 : 0;
    rawSheet('<div class="sheet"><h3>خصم على الفاتورة</h3>' +
      '<p>الإجمالي قبل الخصم ' + money(t.sub) + ' ' + cur + '. الخصم بيتحسب على الفاتورة كلها.</p>' +
      '<div class="seg" style="margin-bottom:8px"><button type="button" class="on" id="dModeAmt">مبلغ</button><button type="button" id="dModePct">نسبة %</button></div>' +
      '<div class="field"><label for="dVal" id="dValLabel">المبلغ (' + cur + ')</label>' +
      '<input id="dVal" type="text" inputmode="decimal" dir="ltr" autocomplete="off" value="' + (curDisc ? curDisc : '') + '"></div>' +
      '<div class="note" id="dCalc" style="font-size:11px"></div>' +
      '<button type="button" class="btn btn-gold btn-block" id="dApply">طبّق الخصم</button>' +
      '<button type="button" class="btn btn-ghost btn-block" id="dClear" style="margin-top:8px">شيل الخصم</button>' +
      '<button type="button" class="btn btn-ghost btn-block" id="sheetCancel" style="margin-top:8px">تراجع</button></div>');
    var mode = 'amt';
    var v = function () { var e = document.getElementById('dVal'); return e ? e.value : ''; };
    function paint() {
      var lab = document.getElementById('dValLabel'), calc = document.getElementById('dCalc');
      var n = Number(String(v()).replace(/[^\d.]/g, '')) || 0;
      var amt = mode === 'pct' ? Math.round(t.sub * Math.min(n, 100) / 100 * 100) / 100 : Math.min(n, t.sub);
      if (lab) lab.textContent = mode === 'pct' ? 'النسبة %' : 'المبلغ (' + cur + ')';
      if (calc) calc.textContent = n ? ('الخصم هيبقى ' + money(amt) + ' ' + cur + ' — الإجمالي بعد الخصم ' + money(t.sub - amt) + ' ' + cur) : '';
    }
    var bAmt = document.getElementById('dModeAmt'), bPct = document.getElementById('dModePct');
    if (bAmt) bAmt.addEventListener('click', function () { mode = 'amt'; bAmt.classList.add('on'); bPct.classList.remove('on'); paint(); });
    if (bPct) bPct.addEventListener('click', function () { mode = 'pct'; bPct.classList.add('on'); bAmt.classList.remove('on'); paint(); });
    var inp = document.getElementById('dVal');
    if (inp) inp.addEventListener('input', paint);
    paint();
    document.getElementById('dApply').addEventListener('click', function () {
      var n = Number(String(v()).replace(/[^\d.]/g, '')) || 0;
      if (n < 0) { P.toast('الخصم مش بالسالب'); return; }
      var amt = mode === 'pct' ? Math.round(t.sub * Math.min(n, 100) / 100 * 100) / 100 : Math.min(n, t.sub);
      if (amt > t.sub) { P.toast('الخصم أكبر من الإجمالي'); return; }
      S.ui.disc = amt;
      closeRawSheet(); render();
    });
    document.getElementById('dClear').addEventListener('click', function () { S.ui.disc = 0; closeRawSheet(); render(); });
    document.getElementById('sheetCancel').addEventListener('click', closeRawSheet);
  }


  /* حفظ الفاتورة: اختيار طريقة الدفع على نفس الشاشة، ومفيش أي تسجيل قبل ما يختار */
  function openSaveInvoice() {
    if (!S.ui.cart.length) { P.toast('الفاتورة فاضية'); return; }
    var tt = P.cartTotals(S.ui.cart, S.ui.disc || 0);
    var cur = S.settings.currency || 'ج.م';
    var methods = P.payOn();
    rawSheet('<div class="sheet"><h3>حفظ الفاتورة</h3>' +
      '<p>الإجمالي ' + money(tt.total) + ' ' + cur + (tt.disc ? ' (بعد خصم ' + money(tt.disc) + ')' : '') + ' — اختار طريقة الدفع.</p>' +
      methods.map(function (m) {
        return '<button type="button" class="opt" data-pay="' + esc(m.id) + '"><span>' + esc(m.name) + '</span>' +
          '<span class="opt-sub">' + (P.isCredit(m.id) ? 'على حساب العميل' : 'الإجمالي كامل') + '</span></button>';
      }).join('') +
      '<button type="button" class="btn btn-ghost btn-block" id="sheetCancel" style="margin-top:8px">تراجع</button></div>');
    var el = sheetNode();
    el.querySelectorAll('[data-pay]').forEach(function (b2) {
      b2.addEventListener('click', function () {
        var m2 = b2.getAttribute('data-pay');
        closeRawSheet();
        postCurrentSale(m2, null);
      });
    });
    var cancel = document.getElementById('sheetCancel');
    if (cancel) cancel.addEventListener('click', closeRawSheet);
  }
  /* تسجيل الفاتورة الحالية بطريقة دفع محددة — نفس منطق شاشة التحصيل */
  function postCurrentSale(method, paidIn) {
    var tt = P.cartTotals(S.ui.cart, S.ui.disc || 0);
    var mm = method || S.ui.payMethod || 'cash';
    var paid = P.isCredit(mm) ? 0 : Math.min(num(paidIn == null ? tt.total : paidIn), tt.total);
    if (paid < 0) paid = 0;
    if (paid < tt.total && !String(S.ui.customer || '').trim()) { P.toast('اكتب اسم العميل عشان الباقي يتسجل عليه'); return; }
    if (P.busy() || !S.ui.cart.length) return;
    var sale2 = {
      id: 's' + P.uid(9), date: (S.ui.date || P.todayISO()), no: (S.ui.no || ''), ts: Date.now(),
      lines: S.ui.cart.map(function (l) {
        var p2 = P.productById(l.productId);
        return { productId: l.productId, name: l.name, qty: l.qty, price: l.price, cost: p2 ? num(p2.cost) : 0, taxPct: l.taxPct };
      }),
      sub: tt.sub, disc: tt.disc, tax: tt.tax, total: tt.total, lineTax: tt.lineTax, lineDisc: tt.lineDisc,
      lineOwnDisc: S.ui.cart.map(function (l) { return num(l.disc || 0); }),
      payment: mm, paid: Math.round(paid * 100) / 100,
      shiftId: (P.currentShift() || {}).id || ('d' + P.todayISO()),
      customer: S.ui.customer || '', phone: S.ui.phone || ''
    };
    if (S.ui.editOf) {
      var orig2 = S.sales.filter(function (x) { return x.id === S.ui.editOf; })[0];
      if (!orig2) { S.ui.editOf = null; P.toast('الفاتورة الأصلية مش موجودة'); return; }
      var vres = P.voidSale(orig2.id, 'تصحيح فاتورة رقم ' + orig2.no);
      if (vres && vres.blocked) { P.toast(vres.blocked); return; }
      sale2.corrects = orig2.id;
      sale2.correctionOf = orig2.no;
      orig2.correctedBy = sale2.id;
      orig2.correctedByNo = '';
    }
    P.commitSale(sale2).then(function (saved) {
      if (!saved) return;
      if (sale2.corrects) {
        var o3 = S.sales.filter(function (x) { return x.id === sale2.corrects; })[0];
        if (o3) { o3.correctedBy = saved.id; o3.correctedByNo = saved.no; P.save(['sales']); }
      }
      S.ui.editOf = null;
      S.ui.cart = []; S.ui.disc = 0; S.ui.q = ''; S.ui.payAmt = null; S.ui.date = null; S.ui.no = '';
      go('#/invoice/' + saved.id); P.toast('اتسجلت ' + saved.no);
      if (S.ui.printAfter) { S.ui.printAfter = false; askPrinter('invoice', function (pid) { P.printInvoice(saved, pid); }); }
      else if (window.Android && window.Android.printPage) askPrinter('invoice', function (pid) { P.printInvoice(saved, pid); });
    });
  }

  function startNewInvoice() {
    var n = S.ui.cart.length;
    function fresh() {
      S.ui.cart = []; S.ui.disc = 0; S.ui.q = ''; S.ui.customer = ''; S.ui.phone = '';
      S.ui.date = null; S.ui.no = ''; S.ui.quickform = false; S.ui.payAmt = null;
      closeRawSheet();
      /* go() لوحده مابيعملش حاجة لو إحنا أصلاً على نفس الشاشة، فبنعيد الرسم بإيدينا */
      go('#/pos'); render();
      var q = document.getElementById('q');
      if (q) { try { q.focus(); } catch (e) {} }
    }
    if (!n) { fresh(); return; }
    P.sheet({ title: 'في فاتورة مفتوحة', text: 'في ' + n + ' صنف في الفاتورة الحالية. تبدأ فاتورة جديدة وتسيبها؟',
      options: [{ label: 'ابدأ فاتورة جديدة', fn: fresh }, { label: 'ارجع للفاتورة دي', fn: function () { go('#/pos'); } }] });
  }

  function setLine(i, field, raw) {
    var l = S.ui.cart[i];
    if (!l) return;
    var txt = String(raw == null ? '' : raw).replace(/[^\d.\-]/g, '');
    if (field === 'qty') l.qty = txt === '' ? '' : (isFinite(Number(txt)) ? Number(txt) : l.qty);
    else l.price = txt === '' ? '' : (isFinite(Number(txt)) ? Number(txt) : l.price);
    var cell = document.querySelector('[data-lt="' + i + '"]');
    if (cell) cell.textContent = money((Number(l.price) || 0) * (Number(l.qty) || 0) - (Number(l.disc) || 0));
    paintTotals();
  }
  function paintTotals() {
    var cur = S.settings.currency || 'ج.م';
    var safe = S.ui.cart.map(function (l) { return Object.assign({}, l, { qty: Number(l.qty) || 0, price: Number(l.price) || 0 }); });
    var t = P.cartTotals(safe, S.ui.disc || 0);
    var a = document.getElementById('sumSub'), b = document.getElementById('sumTotal');
    if (a) a.textContent = money(P.cartTotals(safe, 0).sub);
    if (b) b.textContent = money(t.total);
  }
  function weightPrompt(p) {
    P.sheet({
      title: 'وزن ' + p.name,
      text: 'الصنف بيتوزن بـ' + (p.unit || 'كجم') + '. اكتب الكمية.',
      input: { label: 'الكمية (' + (p.unit || 'كجم') + ')', value: '1', type: 'number' },
      options: [{ label: 'أضف للفاتورة', fn: function (val) { addToCart(p.id, val); } }]
    });
  }

  function catOptions(cur){
    var o='<option value="">بدون تصنيف</option>';
    P.categories().forEach(function(c){o+='<option value="'+esc(c)+'"'+(c===cur?' selected':'')+'>'+esc(c)+'</option>';});
    o+='<option value="__new"'+(cur==='__new'?' selected':'')+'>＋ تصنيف جديد…</option>';
    return o;
  }
  var ACT_PERMS=Object.assign(Object.create(null),{
    savesettings:'settings',setlogo:'settings',synctoggle:'settings',synconce:'settings',saveuser:'users',
    addprinter:'printers',savedefaults:'printers',btsetup:'printers',btsave:'printers',bttest:'printers',saveproduct:'editProduct',
    delproduct:'deleteProduct',delinvoice:'deleteInvoice',voidinvoice:'voidDoc',export:'backups',import:'backups',bknew:'backups',
    checkoutCash:'sell',checkoutCredit:'sell',confirmPay:'sell',returnopen:'return',savereturn:'return',rptprint:'reports',rptshare:'reports',stmtprint:'reports',stmtshare:'reports',
    savecategory:'editProduct',newcatinline:'editProduct',savecount:'count',applyprices:'editPrice',doimport:'import',openshift:'shift',closeshift:'shift',addpurchase:'buy',savepurchase:'buy',saveretpurchase:'buy',addexpense:'expenses',collectcredit:'creditCollect'
  });
  /* if the normal binding threw, put the taps back for the controls that matter */
  function bindSafe(r) {
    function on(sel, fn) {
      var els = document.querySelectorAll(sel);
      for (var i = 0; i < els.length; i++) { if (!els[i].__s) { els[i].__s = 1; els[i].addEventListener('click', fn); } }
    }
    on('[data-go]', function (ev) { ev.preventDefault(); go(this.getAttribute('data-go')); });
    on('[data-add]', function (ev) { ev.preventDefault(); addToCart(this.getAttribute('data-add')); });
    on('[data-act="checkoutCash"]', function (ev) { ev.preventDefault(); checkout('cash'); });
    on('[data-pcat]', function (ev) { ev.preventDefault(); S.ui.cat = this.getAttribute('data-pcat'); render(); });
  }

  function bind(r) {
    document.querySelectorAll('[data-drawer]').forEach(function (b) {
      if (b.__d) return; b.__d = 1;
      b.addEventListener('click', function (e) { e.preventDefault(); openDrawer(); });
    });
    document.querySelectorAll('[data-drawer-close]').forEach(function (b) {
      if (b.__d) return; b.__d = 1;
      b.addEventListener('click', function (e) { e.preventDefault(); closeDrawer(); });
    });
    var dsc = document.getElementById('drawerScrim');
    if (dsc && !dsc.__d) { dsc.__d = 1; dsc.addEventListener('click', closeDrawer); }
    document.querySelectorAll('#drawer [data-go]').forEach(function (b) {
      if (b.__d) return; b.__d = 1;
      b.addEventListener('click', function (e) { e.preventDefault(); closeDrawer(); go(b.getAttribute('data-go')); });
    });
    document.querySelectorAll('[data-go]').forEach(function (b) {
      if (b.closest('#tabbar') || b.__b) return;
      b.__b = 1;
      b.addEventListener('click',function(e){e.preventDefault();if(P.busy())return;if(b.getAttribute('data-hub')==='search'){S.ui.filter='';S.ui.sq='';S.ui.focusStock=true;if(CUR==='stock')render();}go(b.getAttribute('data-go'));});
    });
    document.querySelectorAll('[data-stmtshow]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function (e) {
        e.preventDefault();
        var k2 = b.getAttribute('data-stmtshow');
        S.ui.stmtShow = S.ui.stmtShow || { inv: 1, ret: 1, pay: 1 };
        S.ui.stmtShow[k2] = S.ui.stmtShow[k2] ? 0 : 1;
        render();
      });
    });
    var sc = document.getElementById('stmtCust');
    if (sc && !sc.__b) { sc.__b = 1; sc.addEventListener('change', function () { S.ui.stmtCust = sc.value; render(); }); }
    document.querySelectorAll('[data-stmt]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function (e) { e.preventDefault(); go('#/ledger/' + b.getAttribute('data-stmt')); });
    });
    document.querySelectorAll('[data-stmtrange]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function (e) { e.preventDefault(); S.ui.stmtRange = b.getAttribute('data-stmtrange'); render(); });
    });
    document.querySelectorAll('[data-back]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function (e) {
        e.preventDefault();
        var sheet = document.getElementById('sheet');
        if (sheet && !sheet.hidden && (sheet.innerHTML || '').length) { closeRawSheet(); return; }
        var rr = parse();
        if (rr.name === 'home') return;
        if (MAIN_TABS.indexOf(rr.name) >= 0) { go('#/'); return; }
        go(navPrev());
      });
    });
    document.querySelectorAll('[data-say]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function (e) { e.preventDefault(); startVoice(b.getAttribute('data-say')); });
    });
    document.querySelectorAll('[data-scan]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function (e) { e.preventDefault(); startScan(b.getAttribute('data-scan')); });
    });
    var tb = document.getElementById('tabbar');
    if (tb && !tb.__b) {
      tb.__b = 1;
      tb.addEventListener('click', function (e) {
        var b = e.target.closest('button[data-go]');
        if (b) go(b.getAttribute('data-go'));
      });
    }
    document.querySelectorAll('[data-add]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var pp = P.productById(b.getAttribute('data-add'));
        if (pp && P.isDecimalUnit(pp.unit)) { weightPrompt(pp); return; }
        addToCart(b.getAttribute('data-add'));
      });
    });
    document.querySelectorAll('[data-lq]').forEach(function (inp) {
      if (inp.__b) return; inp.__b = 1;
      inp.addEventListener('input', function () { setLine(inp.getAttribute('data-lq'), 'qty', inp.value); });
    });
    document.querySelectorAll('[data-lp]').forEach(function (inp) {
      if (inp.__b) return; inp.__b = 1;
      inp.addEventListener('input', function () { setLine(inp.getAttribute('data-lp'), 'price', inp.value); });
    });
    var dField = document.getElementById('sDate');
    if (dField && !dField.__b) { dField.__b = 1; dField.addEventListener('click', function () { openDatePicker(); }); }
    document.querySelectorAll('[data-lmenu]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { openLineMenu(Number(b.getAttribute('data-lmenu'))); });
    });
    document.querySelectorAll('[data-ldetails]').forEach(function (b) {
      if (b.__d1) return; b.__d1 = 1;
      b.addEventListener('click', function () { openProductInfo(Number(b.getAttribute('data-ldetails'))); });
    });
    /* ضغط مطول ٣ ثواني يمسح السطر: أي حركة أو رفع الإصبع قبل الميعاد بيلغي */
    document.querySelectorAll('[data-hold]').forEach(function (b) {
      if (b.__h1) return; b.__h1 = 1;
      var t = null, x0 = 0, y0 = 0, done = false;
      function cancel() {
        if (t) { clearTimeout(t); t = null; }
        b.classList.remove('holding');
      }
      b.addEventListener('pointerdown', function (e) {
        if (e.pointerType === 'mouse' && e.button !== 0) return;
        x0 = e.clientX; y0 = e.clientY; done = false;
        b.classList.add('holding');
        t = setTimeout(function () {
          t = null; done = true;
          b.classList.remove('holding');
          var i = Number(b.getAttribute('data-hold'));
          if (S.ui.cart[i]) removeLine(i);
        }, 3000);
      });
      b.addEventListener('pointermove', function (e) {
        if (!t) return;
        if (Math.abs(e.clientX - x0) > 12 || Math.abs(e.clientY - y0) > 12) cancel();
      });
      b.addEventListener('pointerup', cancel);
      b.addEventListener('pointercancel', cancel);
      b.addEventListener('pointerleave', cancel);
      b.addEventListener('contextmenu', function (e) { e.preventDefault(); });
    });
    document.querySelectorAll('[data-ldel]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var i = Number(b.getAttribute('data-ldel')), l = S.ui.cart[i];
        if (!l) return;
        S.ui.cart.splice(i, 1);
        render();
        P.toast('اتشال ' + l.name + ' — الإجمالي بقى ' + money(P.cartTotals(S.ui.cart, S.ui.disc || 0).total) + ' ' + (S.settings.currency || 'ج.م'));
      });
    });
    document.querySelectorAll('[data-focus]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { var el = document.getElementById(b.getAttribute('data-focus')); if (el) el.focus(); });
    });
    document.querySelectorAll('[data-cq]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var p = b.getAttribute('data-cq').split(':');
        var i = Number(p[0]);
        if (!S.ui.cart[i]) return;
        S.ui.cart[i].qty += Number(p[1]);
        if (S.ui.cart[i].qty <= 0) S.ui.cart.splice(i, 1);
        render();
      });
    });
    document.querySelectorAll('[data-filter]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.ui.filter = b.getAttribute('data-filter'); render(); });
    });
    document.querySelectorAll('[data-theme-pick]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.settings.theme = b.getAttribute('data-theme-pick'); P.applyLook(); render(); });
    });
    document.querySelectorAll('[data-font-pick]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.settings.font = b.getAttribute('data-font-pick'); P.applyLook(); render(); });
    });
    document.querySelectorAll('[data-cmp]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.ui.cmp = b.getAttribute('data-cmp'); render(); });
    });
    document.querySelectorAll('[data-tier]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        S.ui.tier = b.getAttribute('data-tier');
        var t2=S.ui.tier;
        S.ui.cart.forEach(function (l) {
          var p = P.productById(l.productId);
          if (p) l.price = P.priceFor(p, t2);
        });
        render();
      });
    });
    document.querySelectorAll('[data-vkind]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.ui.vkind = b.getAttribute('data-vkind'); render(); });
    });
    document.querySelectorAll('[data-vpay]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.ui.vpay = b.getAttribute('data-vpay'); render(); });
    });
    var countQ=document.getElementById('countQ');if(countQ)countQ.addEventListener('input',function(){var value=countQ.value;S.ui.countQ=value;S.ui.countLimit=50;clearTimeout(countQ._timer);countQ._timer=setTimeout(function(){if(CUR!=='count')return;render();var next=document.getElementById('countQ');if(next){next.focus();next.setSelectionRange(value.length,value.length);}},230);});
    document.querySelectorAll('[data-cnt]').forEach(function (el) {
      if (el.__b) return; el.__b = 1;
      el.addEventListener('input', function () {
        S.ui.count = S.ui.count || {};
        S.ui.count[el.getAttribute('data-cnt')] = el.value;
        var p3 = P.productById(el.getAttribute('data-cnt'));
        var sys = p3 ? P.qtyOf(p3) : 0;
        var d3 = el.value === '' ? null : Math.round((num(el.value) - sys) * 1000) / 1000;
        var span = el.nextElementSibling;
        if (span) {
          span.textContent = d3 == null ? '' : d3 === 0 ? 'مطابق' : (d3 > 0 ? '+' : '') + P.fmtQty(d3);
          span.style.color = d3 == null ? 'var(--muted)' : d3 === 0 ? '#2E9E63' : d3 > 0 ? 'var(--navy)' : '#C44A3A';
        }
        var nd = 0, nv = 0;
        Object.keys(S.ui.count).forEach(function(id){
          if(S.ui.count[id]==='')return;
          var pp=P.productById(id);if(!pp)return;
          var dd=Math.round((num(S.ui.count[id])-P.qtyOf(pp))*1000)/1000;
          if (dd) { nd++; nv += dd * num(pp ? pp.cost : 0); }
        });
        var dEl = document.getElementById('cntDiffs'), vEl = document.getElementById('cntVal');
        if (dEl) dEl.textContent = nd;
        if (vEl) { vEl.textContent = money(nv) + ' ' + (S.settings.currency || 'ج.م'); vEl.style.color = nv < 0 ? '#C44A3A' : 'var(--navy)'; }
      });
    });
    var prc = document.getElementById('prCat');
    if (prc && !prc.__b) { prc.__b = 1; prc.addEventListener('change', function () { S.ui.priceCat = prc.value; render(); }); }
    document.querySelectorAll('[data-pret]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { go('#/pret/' + b.getAttribute('data-pret')); });
    });
    document.querySelectorAll('[data-vvoid]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var id3 = b.getAttribute('data-vvoid');
        var v3 = S.vouchers.filter(function (x) { return x.id === id3; })[0];
        if(!v3||P.busy()||!P.guard('voidDoc'))return;
        P.sheet({ title: 'إلغاء السند ' + v3.no, text: 'السند هيفضل موجود ومعلّم ملغي، والفلوس هترجع لرصيد العميل زي ما كانت.', input: { label: 'سبب الإلغاء', value: '', type: 'text' },
          options: [{ label: 'الغِ السند', fn: function (val) {
            P.voidVoucher(v3.id,val).then(function(doc){if(doc){render();P.toast('اتلغى '+doc.no);}});
          } }] });
      });
    });
    document.querySelectorAll('[data-vedit]').forEach(function (b) {
      if (b.__ve) return; b.__ve = 1;
      b.addEventListener('click', function (e) {
        e.preventDefault();
        var id4 = b.getAttribute('data-vedit');
        var vv = S.vouchers.filter(function (x) { return x.id === id4; })[0];
        if (!vv || vv.voided) return;
        S.ui.vedit = vv.id; S.ui.vkind = vv.kind; S.ui.vpay = vv.payment || 'cash';
        S.ui.vparty = vv.party || ''; S.ui.vamt = String(vv.amount); S.ui.vref = vv.ref || '';
        render();
      });
    });
    document.querySelectorAll('[data-vprint]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var id2 = b.getAttribute('data-vprint');
        var vv2 = S.vouchers.filter(function (x) { return x.id === id2; })[0];
        if (vv2) askPrinter('invoice', function (pid) { P.printVoucher(vv2, pid); });
      });
    });
    document.querySelectorAll('[data-vsale]').forEach(function (b) {
      if (b.__vs) return; b.__vs = 1;
      b.addEventListener('click', function (ev) {
        ev.preventDefault(); ev.stopPropagation();
        var sid2 = b.getAttribute('data-vsale');
        var s5 = (S.sales || []).filter(function (x) { return x.id === sid2; })[0];
        if (!s5 || P.busy()) return;
        if (!P.guard('voidDoc')) return;
        voidSaleSheet(s5.id);
      });
    });
    document.querySelectorAll('[data-vret]').forEach(function (b) {
      if (b.__vr) return; b.__vr = 1;
      b.addEventListener('click', function (ev) {
        ev.preventDefault(); ev.stopPropagation();
        var rid = b.getAttribute('data-vret');
        var r4 = (S.returns || []).filter(function (x) { return x.id === rid; })[0];
        if (!r4 || P.busy()) return;
        if (!P.guard('voidDoc')) return;
        P.sheet({ title: 'إلغاء المرتجع ' + r4.no, text: 'المرتجع هيفضل في الدفتر ومعلّم ملغي، والكمية هترجع للبيع تاني والحساب هيرجع زي ما كان قبل المرتجع.', input: { label: 'سبب الإلغاء', value: '', type: 'text' },
          options: [{ label: 'الغِ المرتجع', fn: function (val) {
            var res4 = P.voidReturn(r4.id, val);
            if (res4 && res4.blocked) { P.toast(res4.blocked); return; }
            if (!res4) { P.toast('المرتجع ما اتلغاش.'); return; }
            render(); P.toast('اتلغى ' + res4.no);
          } }] });
      });
    });
    var vp = document.getElementById('vParty');
    if (vp && !vp.__b) { vp.__b = 1; vp.addEventListener('input', function () { S.ui.vparty = vp.value; }); }
    var va = document.getElementById('vAmt');
    if (va && !va.__b) { va.__b = 1; va.addEventListener('input', function () { S.ui.vamt = va.value; }); }
    var vr = document.getElementById('vRef');
    if (vr && !vr.__b) { vr.__b = 1; vr.addEventListener('input', function () { S.ui.vref = vr.value; }); }
    document.querySelectorAll('[data-pay]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        S.ui.payMethod = b.getAttribute('data-pay');
        S.ui.payAmt = null;
        render();
      });
    });
    var bn = document.getElementById('bProdName');
    if (bn && !bn.__b) {
      bn.__b = 1;
      bn.addEventListener('input', function () {
        S.ui.buyName = bn.value;
        var box = document.getElementById('bSuggest');
        if (!box) return;
        var nm = String(bn.value || '').trim();
        if (!nm || findProductByName(nm)) { box.innerHTML = ''; return; }
        box.innerHTML = '<button class="btn btn-ghost btn-block" style="margin-top:6px" id="bSuggestBtn">مفيش صنف بالاسم ده — ضيفه جديد</button>';
        var sb = document.getElementById('bSuggestBtn');
        if (sb) sb.addEventListener('click', function () {
          S.ui.buyQty = v('bQty'); S.ui.buyCost = v('bCost');
          if (S.ui.pdraft) S.ui.pdraft.supplier = v('bSupplier') || '';
          S.ui.buyNew = true;
          go('#/product/new');
        });
      });
    }
    var pa = document.getElementById('payAmt');
    if (pa && !pa.__b) {
      pa.__b = 1;
      pa.addEventListener('input', function () {
        S.ui.payAmt = num(pa.value);
        var t2 = P.cartTotals(S.ui.cart, S.ui.disc || 0);
        var rest = Math.max(0, Math.round((t2.total - num(pa.value)) * 100) / 100);
        var el = document.getElementById('payRest');
        if (el) { el.textContent = money(rest) + ' ' + (S.settings.currency || 'ج.م'); el.style.color = rest > 0 ? '#C44A3A' : 'var(--navy)'; }
      });
    }
    var bqEl = document.getElementById('bQty'), bcEl = document.getElementById('bCost');
    if (bqEl && !bqEl.__b) { bqEl.__b = 1; bqEl.addEventListener('input', function () { S.ui.buyQty = bqEl.value; }); }
    if (bcEl && !bcEl.__b) { bcEl.__b = 1; bcEl.addEventListener('input', function () { S.ui.buyCost = bcEl.value; }); }
    document.querySelectorAll('[data-range]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.ui.range = b.getAttribute('data-range'); render(); });
    });
    document.querySelectorAll('[data-label]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var p = P.productById(b.getAttribute('data-label'));
        if (!p) return;
        if (!p.barcode) { P.toast('اعمل للصنف باركود الأول'); return; }
        P.askPrinter('label', function (pid) { P.printLabels([{ name: p.name, barcode: p.barcode, price: p.price, model: p.model }], pid); });
      });
    });
    document.querySelectorAll('[data-archopen]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var v = String(b.getAttribute('data-archopen') || '').split('|');
        if (v[0] && v[1]) go('#/year/' + v[0] + '/inv/' + v[1]);
      });
    });
    document.querySelectorAll('[data-yopen]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { go('#/year/' + b.getAttribute('data-yopen')); });
    });
    document.querySelectorAll('[data-copen]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { go('#/customer/' + b.getAttribute('data-copen')); });
    });
    document.querySelectorAll('[data-qopen]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { go('#/quote/' + b.getAttribute('data-qopen')); });
    });
    document.querySelectorAll('[data-edit]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { go('#/product/' + b.getAttribute('data-edit')); });
    });
    document.querySelectorAll('[data-open]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function (e) {
        if (e.target.closest('[data-print]')) return;
        go('#/invoice/' + b.getAttribute('data-open'));
      });
    });
    document.querySelectorAll('[data-print]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function (e) {
        e.stopPropagation();
        var s = S.sales.filter(function (x) { return x.id === b.getAttribute('data-print'); })[0];
        if (s) askPrinter('invoice', function (pid) { P.printInvoice(s, pid); });
      });
    });
    document.querySelectorAll('[data-invfont]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.settings.invFont = b.getAttribute('data-invfont'); P.save(['settings']); render(); });
    });
    document.querySelectorAll('[data-invscale]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.settings.invScale = num(b.getAttribute('data-invscale')) || 1; P.save(['settings']); render(); });
    });
    document.querySelectorAll('[data-invhead]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.settings.invHead = b.getAttribute('data-invhead'); P.save(['settings']); render(); });
    });
    document.querySelectorAll('[data-invacc]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.settings.invAccent = b.getAttribute('data-invacc'); P.save(['settings']); render(); });
    });
    document.querySelectorAll('[data-paper-pick]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { S.ui.paper = P.paperKey(b.getAttribute('data-paper-pick')); render(); });
    });
    document.querySelectorAll('[data-paper-set]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var k = P.paperKey(b.getAttribute('data-paper-set'));
        S.ui.paper = k;
        if (P.setInvoicePaper(k)) P.toast('مقاس الفواتير بقى ' + (k === 'a4' ? 'A4' : k + ' مم'));
        render();
      });
    });
    fitPreview();
    document.querySelectorAll('[data-holdresume]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { holdResume(b.getAttribute('data-holdresume')); });
    });
    document.querySelectorAll('[data-holddel]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function (e) { e.stopPropagation(); holdDrop(b.getAttribute('data-holddel')); });
    });
    document.querySelectorAll('[data-delexp]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        P.sheet({ title: 'تمسح المصروف؟', text: 'هيتشال من الحسابات كمان.', options: [{ label: 'امسح', fn: function () { P.delExpense(b.getAttribute('data-delexp')).then(function(ok){if(ok){render();P.toast('اتمسح');}}); } }] });
      });
    });
    document.querySelectorAll('[data-pdel]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var i = Number(b.getAttribute('data-pdel'));
        S.settings.printers.splice(i, 1); P.save(['settings']); render();
      });
    });
    document.querySelectorAll('[data-pedit]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () { printerForm(Number(b.getAttribute('data-pedit'))); });
    });
    var pcatSel=document.querySelector('#pCategory');
    if(pcatSel&&!pcatSel.__b){pcatSel.__b=1;pcatSel.addEventListener('change',function(){var w=document.getElementById('pCatNewWrap');if(w)w.hidden=pcatSel.value!=='__new';if(pcatSel.value==='__new'){var i=document.getElementById('pCategoryNew');if(i)i.focus();}});}
    document.querySelectorAll('[data-delsub]').forEach(function (b) {
      if (b.__d) return; b.__d = 1;
      b.addEventListener('click', function () { P.delSubAccount(b.getAttribute('data-delsub')); render(); });
    });
    document.querySelectorAll('[data-act]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var a = b.getAttribute('data-act');
        if(P.busy()){P.toast('استنى الحفظ يخلص');return;}
        if(!P.unlocked()&&a!=='dologin'&&a!=='signinuser'&&a!=='dologinpin'&&a!=='setpinopen')return;
        var permission=ACT_PERMS[a];if(permission&&!P.guard(permission))return;
        if (a === 'clearCart') { S.ui.cart = []; S.ui.disc = 0; render(); }
        else if (a === 'fixdate') {
          var fid = b.getAttribute('data-id'), fel = document.getElementById('dx_' + fid);
          var fv = String(fel && fel.value || '').trim();
          if (!P.isRealDate(fv)) { P.toast('اكتب تاريخ حقيقي بصيغة 2026-12-18'); return; }
          var fex = (S.expenses || []).filter(function (x) { return x.id === fid; })[0];
          if (!fex) { P.toast('الصف مش موجود'); return; }
          fex.date = fv;
          (S.ledger || []).forEach(function (r) { if (r.type === 'expense' && (r.docId === fid || r.ref === fid)) r.date = fv; });
          if (!P.save(['expenses', 'ledger'])) { P.toast('الحفظ ما تمش — التاريخ ما اتغيرش'); return; }
          render(); P.toast('اتحفظ التاريخ: ' + fv);
        }
        else if (a === 'archsearch') {
          var aq = document.getElementById('archq');
          S.ui.archq = S.ui.archq || {};
          S.ui.archq[b.getAttribute('data-year') || ''] = String(aq && aq.value || '').trim();
          S.ui['pgarch' + (b.getAttribute('data-year') || '')] = 40;
          render();
        }
        else if (a === 'togglevoid') { S.ui.showVoid = !S.ui.showVoid; render(); }
        else if (a === 'newinvoice') { startNewInvoice(); }
        else if (a === 'openDiscount') { openDiscount(); }
        else if (a === 'holdbill') { holdBill(); }
        else if (a === 'printpreview') {
          var pvS = S.sales[S.sales.length - 1];
          var pvId = (location.hash || '').split('/')[2];
          if (pvId) pvS = S.sales.filter(function (x) { return x.id === pvId; })[0] || pvS;
          if (!pvS) { P.toast('مفيش فاتورة'); return; }
          P.applyPaperCSS(P.paperKey(S.ui.paper || S.settings.invoicePaper));
          P.printInvoice(pvS, 'system');
        }
        else if (a === 'checkoutCash') checkout('cash');
        else if (a === 'checkoutCredit') checkout('credit');
        else if(a==='saveproduct')saveProduct(r,b);
        else if (a === 'delproduct') {
          var pid = (r && r.id) || '';
          var pHasHist = P.productHasHistory(pid);
          P.sheet({ title: pHasHist ? 'تشيل الصنف من القائمة؟' : 'تمسح الصنف؟',
            text: pHasHist ? 'الصنف ده ليه حركة، فمش بيتمسح من البيانات: بيتشال من شاشة البيع والقائمة، والتاريخ بتاعه بيفضل في الحسابات.' : 'الصنف ده من غير أي حركة، فبيتشال من البيانات خالص.',
            options: [{ label: pHasHist ? 'شيله من القائمة' : 'امسح', fn: function () {
            if (pHasHist) { var hp = P.productById(pid); if (hp) hp.hidden = true; }
            else S.products = S.products.filter(function (x) { return x.id !== pid; }); P.touchProducts();
            P.save(); go('#/stock'); P.toast(pHasHist ? 'اتشال من القائمة والتاريخ بيفضل' : 'اتمسح');
          } }] });
        }
        else if (a === 'picksku') { openProductPicker(); }
        else if (a === 'fastsearch') { openQuickSearch(); }
        else if (a === 'quickadd') { S.ui.quickform = !S.ui.quickform; render(); }
        else if (a === 'quickaddcancel') { S.ui.quickform = false; render(); }
        else if (a === 'quickaddsave') { saveQuickProduct(); }
        else if (a === 'pickcustomer') { pickCustomer(); }
        else if (a === 'savecustomer') { saveCustomerInline(); }
        else if (a === 'clearCustomer') { S.ui.customer = ''; S.ui.phone = ''; render(); }
        else if (a === 'clearstockq') { S.ui.sq = ''; render(); }
        else if (a === 'hidestorewarn') { S.ui.hideStoreWarn = 1; render(); }
        else if (a === 'opennocost') { S.ui.filter = 'nocost'; go('#/stock'); }
        else if (a === 'rptprint') { P.printHTML(reportPrintHTML((r && r.id) || 'vat'), 'system'); }
        else if (a === 'rptshare') {
          var rt = reportText((r && r.id) || 'vat');
          if (window.Android && window.Android.shareText) window.Android.shareText(rt);
          else if (navigator.share) navigator.share({ text: rt }).catch(function () { });
          else P.toast('المشاركة بتشتغل جوه التطبيق');
        }
        else if (a === 'stmtprint') { P.printHTML(stmtPrintHTML((r && r.id) || 'journal'), 'system'); }
        else if (a === 'stmtshare') {
          var txt = stmtText((r && r.id) || 'journal');
          if (window.Android && window.Android.shareText) window.Android.shareText(txt);
          else if (navigator.share) navigator.share({ text: txt }).catch(function () { });
          else P.toast('المشاركة بتشتغل جوه التطبيق');
        }
        else if(a==='btsetup'){try{if(window.Android&&window.Android.btSetup){window.Android.btSetup();return;}}catch(e){}P.toast('إعدادات البلوتوث مش متاحة من هنا.');}
        else if (a === 'btsave') {
          var bd = document.getElementById('btDev');
          S.settings.btAddress = bd ? bd.value : '';
          /* 119: مقاس الورق بقى على بطاقة الطابعة نفسها — مفيش رقم تاني هنا يتخالف معاها */
          P.save(['settings']); render();
          P.toast(S.settings.btAddress ? 'اتحفظت الطابعة' : 'الطباعة المباشرة اتقفلت');
        }
        else if (a === 'bttest') {
          if (!(window.Android && window.Android.btPrint)) { P.toast('الطباعة المباشرة بتشتغل جوه التطبيق على الموبايل'); return; }
          var bd2 = document.getElementById('btDev');
          var addr = bd2 ? bd2.value : '';
          if (!addr) { P.toast('اختار الطابعة الأول'); return; }
          var test = '<div style="text-align:center"><b style="font-size:15px">' + esc(S.settings.shopName || 'سوفت دريمز') + '</b>' +
            '<div style="font-size:11px">' + esc(S.settings.phone || '') + '</div><hr>' +
            '<div style="font-size:13px;font-weight:700">تجربة طباعة</div>' +
            '<div style="font-size:11px">' + esc(P.fmtDate(P.todayISO())) + ' — ' + esc(P.fmtTime(new Date().toISOString())) + '</div><hr>' +
            '<div style="font-size:11px">لو الكلام طالع صح والورقة كاملة، الطباعة جاهزة.</div></div>';
          window.Android.btPrint(test, addr, Number((document.getElementById('btPaper') || {}).value) || 58);
        }
        else if (a === 'morestock') { S.ui.stockLimit = (num(S.ui.stockLimit) || 60) + 100; render(); }
        else if (a === 'synconce') {
          if (!window.SDSync) { P.toast('المزامنة مش متاحة'); return; }
          P.toast('بزامن...');
          window.SDSync.syncNow().then(function (res) {
            if (res.offline) { P.toast('مفيش نت دلوقتي — البيع شغال عادي'); return; }
            if (res.needAuth) { P.toast('دخل بحساب المدير الأول'); return; }
            if (res.error) { P.toast('المزامنة وقفت — جرّب تاني'); render(); return; }
            if(res.skipped||res.disabled){P.toast('المزامنة مش متاحة دلوقتي');return;}
            render();P.toast(res.errs&&res.errs.length?'المزامنة ما كملتش. راجع التفاصيل.':res.conflicts?'فيه سجلات متعارضة ما اتبدلتش. راجع التفاصيل.':'اتزامن: اتبعت '+(res.pushed||0)+' واتنزل '+(res.pulled||0));
          });
        }
        else if (a === 'synctoggle') {
          S.settings.syncOn = S.settings.syncOn === false;
          P.save(['settings']); render();
          P.toast(S.settings.syncOn === false ? 'المزامنة مقفولة' : 'المزامنة مفتوحة');
        }
        else if (a === 'savetarget') {
          var mtv = num(v('mTarget'));
          S.settings.monthTarget = mtv > 0 ? mtv : 0;
          S.ui.edittarget = false;
          P.save(['settings']); render();
          P.toast(mtv > 0 ? 'اتحفظ هدف الشهر' : 'اتشال الهدف');
        }
        else if (a === 'edittarget') { S.ui.edittarget = true; render(); }
        else if (a === 'toggleTier') {
          var cc = S.customers.filter(function (x) { return x.id === r.id; })[0];
          if (!cc) return;
          cc.tier = P.customerTier(cc) === 'wholesale' ? 'retail' : 'wholesale';
          S.ui.tier = cc.tier;
          P.save(); render();
          P.toast(cc.tier === 'wholesale' ? 'العميل بقى بسعر الجملة' : 'العميل بقى بسعر القطاعي');
        }
        else if (a === 'collectcredit') {
          var cc2 = S.customers.filter(function (x) { return x.id === r.id; })[0];
          if (!cc2) return;
          var amt2 = num(v('colAmt'));
          if (!(amt2 > 0)) { P.toast('اكتب المبلغ'); return; }
          b.disabled=true;P.addVoucher({kind:'in',amount:amt2,payment:v('colPay')||'cash',party:cc2.name,customerId:cc2.id,ref:'تحصيل من الحساب'}).then(function(doc){b.disabled=false;if(!doc)return;render();P.toast('اتسجل '+doc.no);askPrinter('invoice',function(pid){P.printVoucher(doc,pid);});});
        }
        else if (a === 'signout') { P.signOut(); go('#/');render();P.toast('خرجت من وضع المدير'); }
        else if (a === 'dologinpin') {
          var pv = document.getElementById('oPin') ? document.getElementById('oPin').value : '';
          var pm = document.getElementById('oPinMsg');
          function psay(t) { if (pm) pm.textContent = t; }
          if (!/^[0-9]{4,8}$/.test(String(pv || ''))) { psay('اكتب الرقم السري (٤-٨ أرقام)'); return; }
          psay('بنتأكد على الجهاز...');
          P.unlockWithPin(pv).then(function (res) {
            if (res.ok) { go('#/'); render(); P.toast('فتحت البرنامج'); return; }
            if (res.code === 'locked') { render(); return; }
            if (res.code === 'wrong') { psay('الرقم غلط' + (res.wait ? ' — استنى ' + res.wait + ' دقيقة' : (res.left ? ' — فاضل ' + res.left + ' محاولات' : ''))); if (res.wait) render(); return; }
            if (res.code === 'nopin') { psay('مفيش رقم متظبط — ادخل بحساب المدير بالنت مرة واحدة وظبطه من الإعدادات'); return; }
            psay('مش قادر أفتح دلوقتي');
          });
        }
        else if (a === 'setpinopen') {
          /* إعداد جديد ومعاه نسخة احتياطية فيها قفل التطبيق: مفيش رقم على الجهاز،
             فبنخليه يحدد واحد ويدخل — بدل ما يقفل نفسه بره بياناته */
          var sp1 = String(v('pinNew') || '').replace(/[^0-9]/g, '');
          var sp2 = String(v('pinNew2') || '').replace(/[^0-9]/g, '');
          var spm = document.getElementById('setPinMsg');
          function spsay(t) { if (spm) spm.textContent = t; }
          if (!/^[0-9]{4,8}$/.test(sp1)) { spsay('الرقم لازم ٤ لـ ٨ أرقام'); return; }
          if (sp1 !== sp2) { spsay('التأكيد مش مطابق'); return; }
          P.setOwnerPin(sp1).then(function (x) {
            if (!x.ok) { spsay('الرقم ما اتحفظش، جرب تاني'); return; }
            return P.unlockWithPin(sp1).then(function (r) {
              if (!r || !r.ok) { spsay('الرقم اتظبط — جرب تدخل بيه'); render(); return; }
              go('#/'); render(); P.toast('الرقم اتظبط وفتحت البرنامج');
            });
          });
        }
        else if (a === 'savepin') {
          var nw = String(v('pinNew') || '').replace(/[^0-9]/g, '');
          var nw2 = String(v('pinNew2') || '').replace(/[^0-9]/g, '');
          var od = String(v('pinOld') || '').replace(/[^0-9]/g, '');
          if (!/^[0-9]{4,8}$/.test(nw)) { P.toast('الرقم لازم ٤ لـ ٨ أرقام'); return; }
          if (nw !== nw2) { P.toast('التأكيد مش مطابق'); return; }
          if (P.hasPin()) {
            P.checkOwnerPin(od).then(function (r) {
              if (!r.ok) { P.toast(r.code === 'locked' ? 'محاولات كتير — استنى ' + r.minutes + ' دقيقة' : 'الرقم الحالي غلط'); return; }
              P.setOwnerPin(nw).then(function (x) { if (!x.ok) { P.toast('الرقم ما اتحفظش'); return; } render(); P.toast('اتغير الرقم'); });
            });
          } else {
            P.setOwnerPin(nw).then(function (x) { if (!x.ok) { P.toast('الرقم ما اتحفظش'); return; } render(); P.toast('الرقم اتظبط — تقدر تفتح من غير نت'); });
          }
        }
        else if (a === 'clearpin') {
          var od2 = String(v('pinOld') || '').replace(/[^0-9]/g, '');
          if (!P.hasPin()) { P.toast('مفيش رقم متظبط'); return; }
          P.checkOwnerPin(od2).then(function (r) {
            if (!r.ok) { P.toast(r.code === 'locked' ? 'محاولات كتير — استنى ' + r.minutes + ' دقيقة' : 'الرقم الحالي غلط'); return; }
            P.clearOwnerPin(); render(); P.toast('الرقم اتشال — الدخول بقى بحساب المدير بالنت');
          });
        }
        else if (a === 'syncoffline') { P.toast('مفيش نت دلوقتي — كل حاجة بتتحفظ على الموبايل، والمزامنة تشتغل لما النت يرجع'); }
        else if (a === 'dologin') {
          var em = v('aEmail').trim(), pw = document.getElementById('aPass') ? document.getElementById('aPass').value : '';
          var msg = document.getElementById('aMsg');
          function say(t) { if (msg) msg.textContent = t; }
          if (!em || !pw) { say('اكتب الإيميل وكلمة السر'); return; }
          say('بنتأكد من الحساب...');
          window.SDAuth.signIn(em, pw).then(function (res) {
            if (res.ok) { if(!P.signInManager(em,em,res)){say('الجلسة ما اتحفظتش');return;} go('#/');render();P.toast('دخلت كمدير');return; }
            if(res.code==='NOT_OWNER'){say('الحساب ده مش حساب مالك المتجر.');return;}
            if (res.code === 'OFFLINE') { say('محتاج نت عشان أول دخول يتأكد من السيرفر'); return; }
            if (res.code === 'LOCKED') { render(); return; }
            if (res.code === 'INVALID_LOGIN_CREDENTIALS' || res.code === 'EMAIL_NOT_FOUND') {
              say('الإيميل أو كلمة السر غلط' + (res.left ? ' — فاضل ' + res.left + ' محاولات' : ''));
              return;
            }
            say('مش قادر أدخل دلوقتي — جرّب تاني');
          });
        }
        else if (a === 'newfrombuy') {
          S.ui.buyName = String(v('bProdName') || S.ui.buyName || '').trim();
          S.ui.buyQty = v('bQty'); S.ui.buyCost = v('bCost');
          if (S.ui.pdraft) S.ui.pdraft.supplier = v('bSupplier') || (S.ui.pdraft.supplier || '');
          S.ui.buyNew = true;
          go('#/product/new');
        }
        else if (a === 'addphoto') {
          P.sheet({ title: 'صورة الصنف', text: 'من المعرض أو بالكاميرا.', options: [
            { label: 'من المعرض', fn: function () { document.getElementById('fileImages').click(); } },
            { label: 'بالكاميرا', fn: function () { document.getElementById('fileCamera').click(); } }
          ] });
        }
        else if (a === 'enhancephoto') {
          var ep = r && r.id && r.id !== 'new' ? P.productById(r.id) : null;
          var ekey = ep ? ep.image : S.ui.newPhoto;
          if (!ekey) { P.toast('مفيش صورة تتحسّن'); return; }
          P.imageData(ekey).then(function(raw){
            if(!raw){P.toast('الصورة مش موجودة على الموبايل');return;}
            P.toast('بنجهّز الصورة…');
            return SDPhotoEnhance.run(raw).then(function(out){
              if(!out){P.toast('الصورة كبيرة كفاية، مفيش حاجة محتاجة تحسين');return;}
              return P.putImage(out.url,out.thumb).then(function(nk){
                if(!ep){S.ui.newPhoto=nk;render();P.toast('اتحسّنت. احفظ الصنف عشان تثبت.');return;}
                var updated=Object.assign({},ep,{image:nk,updatedAt:Date.now()});
                return P.commitProduct(updated,null,false).then(function(saved){if(saved){render();P.toast('اتحسّنت واتحفظت ('+out.width+'×'+out.height+').');}});
              });
            });
          }).catch(function(){P.toast('التحسين ما كملش. جرّب تاني.');});
        }
        else if (a === 'delphoto') {
          var pp = r && r.id && r.id !== 'new' ? P.productById(r.id) : null;
          if(pp){P.commitProduct(Object.assign({},pp,{image:null}),null,false).then(function(saved){if(saved){render();P.toast('اتمسحت الصورة');}});}else if(S.ui.newPhoto){S.ui.newPhoto=null;render();}
        }
        else if (a === 'printlabel') {
          var lp = r && r.id && r.id !== 'new' ? P.productById(r.id) : null;
          if (!lp) { P.toast('احفظ الصنف الأول'); return; }
          if (!lp.barcode) { P.toast('اعمل للصنف باركود الأول'); return; }
          P.askPrinter('label', function (pid) { P.printLabels([{ name: lp.name, barcode: lp.barcode, price: lp.price, model: lp.model }], pid); });
        }
        else if (a === 'gencode') { var el = document.getElementById('pBarcode'); if(el){el.value=P.newInternalCode();el.dispatchEvent(new Event('input',{bubbles:true}));} }
        else if (a === 'addpurchase') addPurchaseLine();
        else if (a === 'addsub') {
          var saRes = P.addSubAccount(v('saName'), v('saParent'));
          if (!saRes || !saRes.ok) { P.toast(saRes && saRes.code === 'full' ? 'الحساب ده مليان' : 'اكتب اسم الحساب'); return; }
          render(); P.toast('اتضاف ' + saRes.name);
        }
        else if (a === 'clkind') { S.ui.clKind = b.getAttribute('data-k') || 'all'; render(); }
        else if (a === 'clclear') { P.sheet({ title: 'تمسح سجل التغييرات؟', text: 'السجل ده للعرض بس، مسحه مش بيغيّر أي أرقام في الدفاتر.', options: [{ label: 'امسح', fn: function () { P.clearChangeLog(); S.ui.clKind = 'all'; render(); } }, { label: 'بلاش', fn: function () { } }] }); }
        else if (a === 'agingtab') { S.ui.agingTab = b.getAttribute('data-tab') === 'sup' ? 'sup' : 'cust'; render(); }
        else if (a === 'agingprint') { P.printHTML(agingPrintHTML()); }
        else if (a === 'updcheck') { updRun(true); }
        else if (a === 'updget') { updGet2(); }
        else if (a === 'updapply') { updApply2(); }
        else if (a === 'saveopening') {
          var obVals = { cash: num(v('ob1000')), bank: num(v('ob1010')), wallet: num(v('ob1020')), customers: [], suppliers: [] };
          (S.customers || []).forEach(function (c) { obVals.customers.push({ id: c.id, name: String(c.name || '').trim(), amount: num(v('oc_' + c.id)) }); });
          Array.prototype.forEach.call(document.querySelectorAll('[data-sup]'), function (el) {
            obVals.suppliers.push({ name: el.getAttribute('data-sup'), amount: num(el.value) });
          });
          b.disabled = true;
          P.saveOpeningBalances(obVals).then(function (res) {
            b.disabled = false;
            if (!res || !res.ok) { P.toast(res && res.code === 'exists' ? 'الأرصدة الافتتاحية مسجلة بالفعل' : res && res.code === 'empty' ? 'اكتب أرقام الأول' : 'مش قادر أسجل الأرصدة'); return; }
            render(); P.toast('اتسجلت الأرصدة الافتتاحية');
          });
        }
        else if(a==='savepurchase')savePurchase(b);
        else if (a === 'addexpense') {
          var amt = num(v('eAmt'));
          if(!v('eCat').trim()||amt<=0||!Number.isFinite(amt)) { P.toast('اكتب البند والمبلغ'); return; }
          var _edt=String(v('eDate')||'').trim();if(_edt&&!P.isRealDate(_edt)){P.toast('التاريخ ده مش يوم حقيقي — اكتب التاريخ صح أو سيبه فاضي وهيتحسب النهاردة');var _ee=document.getElementById('eDate');if(_ee)_ee.value=P.todayISO();return;}
            b.disabled=true;P.addExpense({id:'e'+P.uid(12),cat:v('eCat').trim(),amount:amt,date:_edt||P.todayISO(),note:v('eNote').trim(),method:(v('ePay')||'cash'),taxPct:num(v('eTax')||0),account:(v('eAcc')||'6000')}).then(function(doc){b.disabled=false;if(!doc)return;render();0;});
        }
        else if (a === 'addprinter') printerForm(-1);
        else if (a === 'savedefaults') {
          S.settings.defInvoice = v('defInv'); S.settings.defLabel = v('defLab');
          P.save(['settings']); 0;
        }
        else if (a === 'stttest') {
          var tu = v('sSttUrl').trim(), tk = v('sSttTok').trim();
          if (!tu) { P.toast('حط رابط الخدمة الأول'); return; }
          P.toast('بختبر الخدمة…');
          window.VOICE.test({ url: tu, key: tk }).then(function () {
            P.toast('الخدمة ردّت — الإعدادات شغالة ✓');
          }).catch(function (e) {
            var c = e && e.code;
            if (c === 'offline') P.toast('مفيش إنترنت دلوقتي — جرّب لما النت يرجع');
            else if (c === 'key') P.toast('مفتاح الجهاز مرفوض — راجع المفتاح أو الرابط');
            else if (c === 'unset') P.toast('الرابط مش مظبوط — راجع رابط الوسيط');
            else if (c === 'net') P.toast('الخدمة مش بترد دلوقتي — راجع الرابط');
            else P.toast('الخدمة مردتش — راجع الرابط والمفتاح');
          });
        }
        else if (a === 'savesettings') {
          if(!P.can('settings'))return;
          var _sBefore = { shopName: S.settings.shopName, phone: S.settings.phone, currency: S.settings.currency, address: S.settings.address, taxPct: S.settings.taxPct, taxNo: S.settings.taxNo, invoiceCopies: S.settings.invoiceCopies, requireAppLock: S.settings.requireAppLock };
          var newPass=v('sBkPass');
          if(newPass && newPass.length<8){P.toast('كلمة سر النسخ لازم تكون 8 حروف على الأقل');return;}
          if(newPass && !P.setBkPass(newPass)){P.toast('كلمة سر النسخ ما اتحفظتش');return;}
          var wantLock = !!(document.getElementById('sAppLock')||{}).checked;
          if (wantLock && !(P.hasPin && P.hasPin()) && !(S.users || []).filter(function (u) { return u.active !== false; }).length) {
            P.toast('ظبط رقم المالك السري الأول — من غيره البرنامج يقفل ومش هتقدر تفتحه من غير نت');
            return;
          }
          var _sBeforeLock = S.settings.requireAppLock;
          S.settings.requireAppLock=wantLock;
          S.settings.managerGate=!!(document.getElementById('sManagerGate')||{}).checked;
          S.settings.shopName = v('sName').trim() || 'سوفت دريمز';
          S.settings.phone = v('sPhone').trim();
          S.settings.currency = v('sCur').trim() || 'ج.م';
          S.settings.address = v('sAddr').trim();
          S.settings.taxPct = Math.min(100,Math.max(0,num(v('sTax'))));
          /* الحد العام اتشال: حد التنبيه بيتسجل على الصنف نفسه */
          S.settings.taxNo = v('sTaxNo').trim();
          S.settings.quoteDays = num(v('sQuoteDays')) || 7;
          S.settings.footer = v('sFooter');
          S.settings.invoiceCopies = Math.max(1, num(v('sCopies')) || 2);
          ['invShowCustName','invShowCustPhone','invShowPrevBal','invShowItemNo','invShowExpiry','invShowDesc','invShowImage','invCut','invDrawer'].forEach(function (k) {
            var el = document.getElementById(k);
            if (el) S.settings[k] = el.checked ? 1 : 0;
          });
          var invMg = num(v('sInvMargin'));
          S.settings.invMarginMm = (invMg >= 5 && invMg <= 25) ? invMg : 10;
          S.settings.sttUrl = v('sSttUrl').trim();
          S.settings.sttToken = v('sSttTok').trim();
          P.payMethods().forEach(function (m) {
            if (m.id === 'cash' || m.id === 'credit') return;
            var el = document.getElementById('pm_' + m.id);
            if (el) m.wallet = String(el.value || '').trim();
          });
          P.applyLook();
          try {
            var _sAfter = { shopName: S.settings.shopName, phone: S.settings.phone, currency: S.settings.currency, address: S.settings.address, taxPct: S.settings.taxPct, taxNo: S.settings.taxNo, invoiceCopies: S.settings.invoiceCopies, requireAppLock: S.settings.requireAppLock };
            var _ch = [];
            Object.keys(_sAfter).forEach(function (k) { if (String(_sBefore[k] == null ? '' : _sBefore[k]) !== String(_sAfter[k] == null ? '' : _sAfter[k])) _ch.push(k); });
            if (_sBeforeLock !== S.settings.requireAppLock && _ch.indexOf('requireAppLock') < 0) _ch.push('requireAppLock');
            if (_ch.length) P.logChange('إعدادات', _ch.join('، '), _ch.map(function (k) { return k + ': ' + (_sBefore[k] == null ? '' : _sBefore[k]); }).join(' · '), _ch.map(function (k) { return k + ': ' + (S.settings[k] == null ? '' : S.settings[k]); }).join(' · '));
          } catch (e) { }
          if(!P.save(['settings']))return; render(); 0;
          if(newPass)P.dailyBackup();
        }
        else if (a === 'setlogo') {
          P.sheet({ title: 'لوجو المتجر', text: 'من المعرض أو بالكاميرا.', options: [
            { label: 'من المعرض', fn: function () { S.ui.logoPick = true; document.getElementById('fileImages').click(); } },
            { label: 'بالكاميرا', fn: function () { S.ui.logoPick = true; document.getElementById('fileCamera').click(); } }
          ] });
        }
        else if (a === 'closeyear') {
          var inf = P.yearSummary();
          P.sheet({ title: 'تقفل سنة ' + inf.year + '؟',
            text: 'هتقفل المبيعات والمصاريف والمخزون على أرقام النهاردة، والتطبيق هيفتح سنة ' + (inf.year + 1) + ' بأرصدة افتتاحية أوتوماتيك. مش هينفع ترجع تعدل السنة المقفولة.',
            options: [{ label: 'أيوه، اقفل وافتح سنة جديدة', fn: function () {
              if (S.ui.closing) { P.toast('الإقفال شغال — استنى يخلص'); return; }
              S.ui.closing = true;
              P.toast('بكتب أرشيف السنة وبقراه تاني…');
              P.closeYear().then(function (a3) {
                go('#/year/' + a3.year);
                P.toast('اتقفلت سنة ' + a3.year + ' — الأرشيف اتكتب واتقرا');
              }).catch(function (e) {
                var c = e && e.code;
                S.ui.closing = false;
                if (c === 'archived') P.toast('سنة ' + ((e && e.year) || '') + ' ليها أرشيف خلاص — مش هتتقفل تاني');
                else if (c === 'empty') P.toast('مفيش فواتير ولا حركات في السنة دي — مفيش حاجة تتقفل');
                else if (c === 'verify') P.toast('الأرشيف ما اتأكدش من القرص — مفيش حاجة اتغيرت، البيانات زي ما هي');
                else if (c === 'save') P.toast('الأرشيف اتكتب بس حفظ السنة الجديدة ما كملش — راجع المساحة');
                else if (c === 'denied') P.toast('الإقفال للمدير بس');
                else if (c === 'busy') P.toast('فيه عملية تانية شغالة — جرّب بعد لحظة');
                else if (c === 'range') P.toast('تاريخ الإقفال قبل بداية السنة — راجع إعدادات الإقفال');
                else P.toast('الإقفال ما تمش — مفيش حاجة اتغيرت');
              }).then(function () { S.ui.closing = false; });
            } }] });
        }
        else if (a === 'pickimport') {
          if (window.Android && window.Android.pickJsonFile) window.Android.pickJsonFile();
          else document.getElementById('impFile').click();
        }
        else if (a === 'readpaste') {
          var ta = document.getElementById('impPaste');
          var txt = ta ? String(ta.value || '') : '';
          if (!txt.trim()) { P.toast('الصق الصفوف الأول'); return; }
          importFromText(txt, 'اللي لصقته');
        }
        else if (a === 'doimport') { runImport(b); }
        else if (a === 'bknew') { P.makeBackup(false).then(function () { loadBackups(); }); }
        else if (a === 'export') P.exportAll();
        else if (a === 'import') {
          if (window.Android && window.Android.pickJsonFile) window.Android.pickJsonFile();
          else document.getElementById('fileImport').click();
        }
        else if (a === 'wipe') {
          P.sheet({ title: 'تمسح كل البيانات؟', text: 'المنتجات والفواتير والمصاريف كلها هتتشال. اعمل نسخة احتياطية الأول.', options: [{ label: 'امسح كل حاجة', fn: function () {
            S.products = []; P.touchProducts(); S.sales = []; S.purchases = []; S.expenses = []; S.ledger = []; S.seq = { sale: 1, purchase: 1, label: 1 };
            P.save(); go('#/'); P.toast('اتمسحت');
          } }] });
        }
        else if (a === 'doclear') {
          var liveP = (S.products || []).filter(function (p) { return !p.hidden; });
          var withH = liveP.filter(function (p) { return P.productHasHistory(p.id); }).length;
          var noH = liveP.length - withH;
          P.sheet({ title: 'تمسح المنتجات من القائمة؟',
            text: withH + ' صنف ليه حركة هيتشال من الشاشة والتاريخ بتاعه بيفضل. ' + noH + ' صنف من غير حركة هيتشال من البيانات خالص. اعمل نسخة احتياطية الأول لو محتاج ترجع.',
            options: [
              { label: 'امسح', fn: function () {
                var res = P.hideProducts(liveP.map(function (p) { return p.id; }));
                if (!res.ok) { P.toast('المسح ما اتحفظش — جرّب تاني'); return; }
                go('#/clearproducts'); render();
                P.toast('اتشالوا من القائمة: ' + res.hidden + ' مخفي و' + res.deleted + ' متمسوح');
              } },
              { label: 'رجوع', fn: function () {} }
            ] });
        }
        else if (a === 'makequote') {
          if (!S.ui.cart.length) { P.toast('الفاتورة فاضية'); return; }
          var q = P.createQuote(S.ui.cart, S.ui.customer || '', S.ui.phone || '');
          S.ui.cart = []; S.ui.disc = 0; render();
          go('#/quote/' + q.id);
          P.toast('اتعمل ' + q.no + ' — مفيش حاجة اتغيرت في المخزون');
        }
        else if (a === 'qconvert') {
          var qq = S.quotes.filter(function (x) { return x.id === (r && r.id); })[0];
          if (!qq) return;
          P.sheet({ title: 'تحويل لعرض سعر لفاتورة', text: 'هيتسجل بيع وبيتخصم من المخزون ويتحسب في الحسابات.', options: [
            { label: 'نقدي', fn: function () { Promise.resolve(P.quoteToSale(qq,'cash')).then(function(s5){if(s5){go('#/invoice/'+s5.id);P.toast('اتحولت لفاتورة '+s5.no);}}); } },
            { label: 'آجل', fn: function () { Promise.resolve(P.quoteToSale(qq,'credit')).then(function(s6){if(s6){go('#/invoice/'+s6.id);P.toast('اتحولت لفاتورة '+s6.no);}}); } }
          ] });
        }
        else if (a === 'qopeninvoice') {
          var q3 = S.quotes.filter(function (x) { return x.id === (r && r.id); })[0];
          if (q3 && q3.saleId) go('#/invoice/' + q3.saleId);
        }
        else if (a === 'qprint') {
          var q4 = S.quotes.filter(function (x) { return x.id === (r && r.id); })[0];
          if (q4) P.askPrinter('invoice', function (pid) { P.printQuote(q4, pid); });
        }
        else if (a === 'qshare') {
          var q5 = S.quotes.filter(function (x) { return x.id === (r && r.id); })[0];
          if (!q5) return;
          var cur2 = S.settings.currency || 'ج.م';
          var t5 = 'عرض سعر ' + q5.no + ' من ' + (S.settings.shopName || '') + '\n' +
            q5.lines.map(function (l) { return l.name + ' × ' + l.qty + ' = ' + money(l.price * l.qty); }).join('\n') +
            '\nالإجمالي: ' + money(q5.total) + ' ' + cur2 + '\nساري ' + num(S.settings.quoteDays || 7) + ' أيام';
          if (window.Android && window.Android.shareText) window.Android.shareText(t5); else P.toast('المشاركة بتشتغل جوه التطبيق');
        }
        else if (a === 'reportshare') {
          var txt = reportText();
          if (window.Android && window.Android.shareText) window.Android.shareText(txt); else P.toast('المشاركة بتشتغل جوه التطبيق');
        }
        else if (a === 'reportexport') {
          var txt2 = reportText();
          if (window.Android && window.Android.shareFile) window.Android.shareFile('report-' + (S.ui.from || P.todayISO()) + '.txt', txt2);
          else P.toast('التصدير بيشتغل جوه التطبيق');
        }
        else if (a === 'reportprint') {
          if (window.Android && window.Android.printPage) window.Android.printPage ? (function(){ var a2=document.getElementById('printArea'); a2.innerHTML=reportHTML(); setTimeout(function(){ window.Android.printPage(); },150); })() : null;
          else { var a3=document.getElementById('printArea'); a3.innerHTML=reportHTML(); window.print(); }
        }
        else if (a === 'returnopen') { go('#/return/' + (r && r.id)); }
        else if (a === 'savereturn') {
          var sale = S.sales.filter(function (x) { return x.id === (r && r.id); })[0];
          if (!sale) return;
          var items = [];
          document.querySelectorAll('.rqty').forEach(function (el) {
            var q = num(el.value);
            if (q > 0) items.push({ productId: el.getAttribute('data-pid'), qty: q });
          });
          if (!items.length) { P.toast('اكتب كمية المرتجع'); return; }
          b.disabled=true;P.commitReturn(sale,items).then(function(ret){
            b.disabled=false;if(!ret)return;
            if(ret.blocked){P.toast('المرتجع مش مطابق لباقي الفاتورة. راجع الفاتورة مع المدير.');return;}
            go('#/invoice/'+sale.id);P.toast('اتسجل '+ret.no);
          });
        }
        else if (a === 'printinvoice') {
          var s2 = S.sales.filter(function (x) { return x.id === (r && r.id); })[0];
          if (s2) askPrinter('invoice', function (pid) { P.printInvoice(s2, pid); });
        }
        else if (a === 'savevoucher') {
          var party=v('vParty').trim(),amt=num(v('vAmt')),kind=S.ui.vkind||'in';
          if(!party||amt<=0||!Number.isFinite(amt)){P.toast('اكتب الاسم ومبلغ أكبر من صفر.');return;}
          if(!P.guard(kind==='in'?'voucherIn':'voucherOut'))return;
          var pay=S.ui.vpay||'cash';
          var refTxt=v('vRef').trim();
          var editId=S.ui.vedit;
          b.disabled=true;
          if(editId){
            /* تعديل: إلغاء الأصل بقيد تصحيح + سند جديد صح، والأصل بيفضل في السجل */
            var orig=S.vouchers.filter(function(x){return x.id===editId;})[0];
            if(!orig){b.disabled=false;P.toast('السند الأصلي مش موجود.');return;}
            if(orig.voided){b.disabled=false;P.toast('السند ده ملغي — اعمل سند جديد.');return;}
            P.voidVoucher(editId,'تصحيح سند '+orig.no).then(function(voided){
              if(!voided){b.disabled=false;P.toast('التعديل ما تمش.');return;}
              return P.addVoucher({kind:kind,amount:amt,payment:pay,party:party,ref:refTxt,corrects:orig.id,correctionOf:orig.no}).then(function(doc){
                b.disabled=false;if(!doc)return;
                S.ui.vedit=null;S.ui.vamt='';S.ui.vref='';S.ui.vparty='';render();
                P.toast('اتعدل — '+orig.no+' اتلغى بقيد تصحيح واتسجل '+doc.no);
                askPrinter('invoice',function(pid){P.printVoucher(doc,pid);});
              });
            });
            return;
          }
          P.addVoucher({kind:kind,amount:amt,payment:pay,party:party,ref:refTxt}).then(function(doc){
            b.disabled=false;if(!doc)return;
            S.ui.vamt='';S.ui.vref='';S.ui.vparty='';render();P.toast('اتسجل '+doc.no);
            askPrinter('invoice',function(pid){P.printVoucher(doc,pid);});
          });
        }
        else if (a === 'cancelveedit') {
          S.ui.vedit = null; S.ui.vamt = ''; S.ui.vref = ''; S.ui.vparty = ''; render();
        }
        else if (a === 'saveuser') {
          var un = v('uName').trim(), ur = v('uRole'), up = v('uPass'), up2 = v('uPass2');
          if (!un) { P.toast('اكتب الاسم'); return; }
          if (up.length < 4) { P.toast('كلمة السر 4 حروف على الأقل'); return; }
          if (up !== up2) { P.toast('كلمتين السر مش زي بعض'); return; }
          var perms = [];
          if (ur === 'custom') document.querySelectorAll('.uPerm').forEach(function (c) { if (c.checked) perms.push(c.value); });
          P.createUser({ name: un, role: ur, password: up, perms: perms }).then(function () {
            render(); P.toast('اتضاف ' + un);
          }).catch(function (e2) {
            P.toast(e2.message === 'exists' ? 'فيه مستخدم بالاسم ده' : 'كلمة السر قصيرة');
          });
        }
        else if (a === 'signinuser') {
          var sn = v('suName').trim(), sp = document.getElementById('suPass') ? document.getElementById('suPass').value : '';
          var mEl = document.getElementById('suMsg');
          if (!sn || !sp) { if (mEl) mEl.textContent = 'اكتب الاسم وكلمة السر'; return; }
          if (mEl) mEl.textContent = 'بنتأكد...';
          P.verifyUser(sn, sp).then(function (u) {
            if (!u) { if (mEl) mEl.textContent = 'الاسم أو كلمة السر غلط'; return; }
            if(!P.signInUser(u)){if(mEl)mEl.textContent='الجلسة ما اتحفظتش';return;}
            go('#/');render(); P.toast('أهلاً ' + u.name);
          });
        }
        else if (a === 'signoutuser') { P.signOut(); go('#/login'); P.toast('خرجت'); }
        else if (a === 'saveemp') {
          var nm = v('empName').trim();
          if (!nm) { P.toast('اكتب اسم الموظف'); return; }
          P.saveEmployee({ name: nm, phone: v('empPhone'), role: v('empRole'), salary: num(v('empSalary')), hireDate: v('empHire') });
          render(); P.toast('اتضاف ' + nm);
        }
        else if (a === 'runpayroll') {
          var mth = S.ui.payMonth || P.todayISO().slice(0, 7);
          var lines = [];
          var draftNow = P.payrollDraft(mth);
          document.querySelectorAll('[data-prow]').forEach(function (row) {
            var id = row.getAttribute('data-prow');
            var d = draftNow.filter(function (x) { return x.employeeId === id; })[0];
            if (!d) return;
            var abs = row.querySelector('.payAbs'), ded = row.querySelector('.payDed'), adv = row.querySelector('.payAdv');
            lines.push({ employeeId: id, name: d.name, base: d.base, workDays: d.workDays,
              absenceDays: num(abs && abs.value), otherDeduction: num(ded && ded.value),
              advanceRecovered: num(adv && adv.value), additions: 0, paid: true, method: 'cash' });
          });
          if (!lines.length) { P.toast('مفيش صفوف'); return; }
          P.sheet({ title: 'اعتماد مسير ' + mth, text: 'هيتسجل مصروف رواتب على الشهر، وكل سلفة تتخصم من رصيدها.', options: [
            { label: 'اعتمد', fn: function () {
              var res = P.commitPayroll(mth, lines, '');
              render();
              P.toast(res.posted ? 'اتعتمد مسير ' + mth + ' — صافي ' + money(res.total) : 'مفيش حاجة تتعتمد');
            } }] });
        }
        else if(a==='newcatinline'){
          var selC=document.getElementById('pCategory'), inpC=document.getElementById('pCategoryNew'), wrapC=document.getElementById('pCatNewWrap');
          var nameC=(inpC?inpC.value:'').trim().replace(/\s+/g,' ');
          b.disabled=true;
          P.addCategory(nameC).then(function(out){b.disabled=false;
            if(!out){P.toast('التصنيف ما اتحفظش.');return;}
            if(out.error){P.toast(out.error==='duplicate'?'التصنيف ده موجود بالفعل.':'اكتب اسم تصنيف من ١ إلى ٧٠ حرف.');return;}
            if(selC){var opt=document.createElement('option');opt.value=out.name;opt.textContent=out.name;var tail=selC.querySelector('option[value="__new"]');if(tail)selC.insertBefore(opt,tail);else selC.appendChild(opt);selC.value=out.name;}
            if(wrapC)wrapC.hidden=true;
            if(inpC)inpC.value='';
            P.toast('اتحفظ التصنيف '+out.name);
          });
        }
        else if(a==='savecategory'){
          var n=v('stockCategory');b.disabled=true;P.addCategory(n).then(function(out){b.disabled=false;if(!out)return;if(out.error){P.toast(out.error==='duplicate'?'التصنيف ده موجود بالفعل.':'اكتب اسم تصنيف من ١ إلى ٧٠ حرف.');return;}render();P.toast('اتحفظ التصنيف '+out.name);});
        }
        else if(a==='morecount'){S.ui.countLimit=(S.ui.countLimit||50)+50;render();}
        else if (a === 'savecount') {
          var draft=S.ui.count||{}, ids=Object.keys(draft).filter(function(id){return draft[id]!=='';}), entries=[];
          if(!ids.length){P.toast('اكتب الكميات اللي عدّيتها.');return;}
          for(var i=0;i<ids.length;i++){var id=ids[i],product=P.productById(id),n=Number(draft[id]);if(!product||!Number.isFinite(n)||n<0){P.toast('راجع كميات الجرد. لازم تكون صفر أو أكبر.');return;}entries.push({productId:id,counted:n,before:P.qtyOf(product)});}
          var changes=entries.filter(function(e){return Math.round((e.counted-e.before)*1000)!==0;}).length;
          if(!changes){P.toast('الكميات اللي كتبتها مطابقة. مفيش تسويات.');return;}
          P.sheet({title:'احفظ الجرد اليدوي؟',text:'هيتسجل فرق '+changes+' صنف. الأصناف اللي ما كتبتلهاش كمية مش هتتغير.',options:[{label:'احفظ فرق الجرد',fn:function(){
            P.commitStockCount(entries,'جرد يدوي').then(function(out){if(!out)return;if(out.changed){P.toast('المخزون اتغير قبل الحفظ. راجع الفروق وحاول تاني.');render();return;}S.ui.count=Object.create(null);render();P.toast('اتسجل الجرد '+out.ref+'، '+out.posted+' تسوية.');});
          }}]});
        }
        else if(a==='clearcount'){S.ui.count=Object.create(null);render();}
        else if (a === 'applyprices') {
          var pct2 = num(v('prPct')), rnd2 = num(v('prRound'));
          if (!pct2) { P.toast('اكتب نسبة التغيير'); return; }
          var catSel = v('prCat');
          var ids2 = S.products.filter(function (p2) { return !catSel || String(p2.category || '') === catSel; }).map(function (p2) { return p2.id; });
          var n2 = P.bulkPriceEdit(ids2, pct2, rnd2);
          S.ui.pct = pct2; S.ui.round = rnd2;
          render();
          P.toast('اتغير سعر ' + n2 + ' صنف');
        }
        else if (a === 'savedamage') {
          var dp = findProductByName(v('dmgProd'));
          if (!dp) { P.toast('اختار صنف موجود'); return; }
          var dq = num(v('dmgQty'));
          if (!(dq > 0)) { P.toast('اكتب الكمية'); return; }
          var dres = P.damagedStock(dp.id, dq, v('dmgNote'));
          render();
          if (dres) P.toast('اتسجل التلف ' + dres.ref);
        }
        else if (a === 'savetransfer') {
          var tf = v('trFrom'), tt = v('trTo'), ta = num(v('trAmt'));
          if (tf === tt) { P.toast('اختار عميلين مختلفين'); return; }
          var tres = P.transferCustomerCredit(tf, tt, ta, '');
          render();
          if (tres) P.toast('اتحول ' + money(tres.amount) + ' من ' + tres.from + ' إلى ' + tres.to);
        }
        else if (a === 'dispNext') { S.ui.dispIdx = Math.min(S.products.length - 1, (S.ui.dispIdx || 0) + 1); render(); }
        else if (a === 'dispPrev') { S.ui.dispIdx = Math.max(0, (S.ui.dispIdx || 0) - 1); render(); }
        else if (a === 'saveretpurchase') {
          var pur2 = S.purchases.filter(function (x) { return x.id === (r && r.id); })[0];
          if (!pur2) return;
          var items2 = [];
          document.querySelectorAll('.prqty').forEach(function (el) {
            var q2 = num(el.value);
            if (q2 > 0) items2.push({ productId: el.getAttribute('data-pid'), qty: q2 });
          });
          if (!items2.length) { P.toast('اكتب الكميات الراجعة'); return; }
          b.disabled=true;P.commitPurchaseReturn(pur2,items2).then(function(doc){b.disabled=false;if(doc){go('#/buy');P.toast('اتسجل '+doc.no);}});
        }
        else if (a === 'voidinvoice') {
          var s9 = S.sales.filter(function (x) { return x.id === (r && r.id); })[0];
          if (!s9) return;
          voidSaleSheet(s9.id);
        }
        else if (a === 'newcustomer') {
          P.sheet({
            title: 'عميل جديد',
            text: 'اكتب الاسم، والتليفون لو عايز. العميل بيتسجل في حسابك وبيبان في شاشة البيع بعد كده.',
            html: '<div class="field"><label>اسم العميل</label><input id="ncName" autocomplete="off" placeholder="مثال: السيد رجب"></div>' +
              '<div class="field"><label>التليفون (اختياري)</label><input id="ncPhone" type="tel" inputmode="tel" dir="ltr" autocomplete="off" placeholder="01xxxxxxxxx"></div>',
            options: [],
            wire: function (el) {
              var btn = document.createElement('button');
              btn.type = 'button';
              btn.className = 'btn btn-gold btn-block';
              btn.textContent = 'سجّل العميل';
              btn.addEventListener('click', function () {
                var nm = el.querySelector('#ncName'), ph = el.querySelector('#ncPhone');
                var name = nm ? String(nm.value || '').trim() : '';
                if (!name) { P.toast('اكتب اسم العميل'); if (nm) nm.focus(); return; }
                var before = (S.customers || []).length;
                var c = P.ensureCustomer(name, ph ? String(ph.value || '').trim() : '');
                el.hidden = true; el.innerHTML = '';
                render();
                P.toast(c && (S.customers || []).length > before ? 'اتسجل ' + name : 'العميل ده متسجل بالفعل');
              });
              el.querySelector('.sheet').appendChild(btn);
              var f = el.querySelector('#ncName'); if (f) f.focus();
            }
          });
        }
        else if (a === 'calcKey') {
          var ck = b.getAttribute('data-ck');
          var outEl = document.getElementById('calcOut');
          if (!outEl) return;
          S.ui.calc = String(S.ui.calc == null ? '' : S.ui.calc);
          if (ck === 'C') S.ui.calc = '';
          else if (ck === 'back') S.ui.calc = S.ui.calc.slice(0, -1);
          else if (ck === '=') { var rv = calcEval(S.ui.calc); S.ui.calc = rv == null ? '' : String(rv); }
          else S.ui.calc += ck;
          outEl.textContent = S.ui.calc || '0';
        }
        else if (a === 'editsale') {
          var sE = S.sales.filter(function (x) { return x.id === (r && r.id); })[0];
          if (!sE || sE.voided) return;
          S.ui.cart = (sE.lines || []).map(function (l) {
            return { productId: l.productId, name: l.name, qty: l.qty, price: l.price, disc: Number(l.disc || 0), taxPct: l.taxPct };
          });
          S.ui.customer = sE.customer || ''; S.ui.phone = sE.phone || '';
          S.ui.disc = Number(sE.disc || 0); S.ui.editOf = sE.id; S.ui.no = ''; S.ui.date = null; S.ui.q = '';
          go('#/pos'); render();
          P.toast('بتعدل فاتورة ' + sE.no + ' — الحفظ هيلغي الأصل ويسجل التصحيح');
        }
        else if (a === 'printinvoice2') {
          var s4 = S.sales.filter(function (x) { return x.id === (r && r.id); })[0];
          if (s4) askPrinter('invoice', function (pid) { P.printInvoiceCopies(s4, pid, 2); });
        }
        else if (a === 'wainvoice') {
          var waSale = S.sales.filter(function (x) { return x.id === (S.ui.openSale || ''); })[0] || S.sales[S.sales.length - 1];
          if (waSale) {
            var waPhone = String(waSale.phone || '').replace(/[^0-9]/g, '');
            if (window.Android && window.Android.shareInvoicePdf) {
              var finished = false;
              var timer = setTimeout(function () {
                if (finished) return;
                finished = true;
                P.sheet({ title: 'إرسال الفاتورة', text: 'المشاركة ما ردّتش خلال 20 ثانية. الفاتورة اتعملت على الجهاز، بس مش عارفين وصلت ولا لأ. جرّب تاني، ولو فضلت كده بلّغني.', options: [
                  { label: 'جرّب تاني', fn: function () { go('#/invoice/' + waSale.id); } },
                  { label: 'تمام', fn: function () { } }] });
              }, 20000);
              window.__pdfWatch = function () { if (!finished) { finished = true; clearTimeout(timer); } };
              try {
                P.toast('بيجهّز الفاتورة…');
                var waHtml = P.invoiceHTMLA4Share(waSale);
                try { if (window.__pdfNote) window.__pdfNote('st:html:' + String(waHtml == null ? 'null' : waHtml.length)); } catch (e2) { }
                /* 119: اسم ملف بيتقري، وسطر بيتبعت مع الفاتورة */
                var waB = P.invoiceBalance(waSale);
                var waCur = (S.settings.currency || 'ج.م');
                var waCap = 'فاتورة رقم ' + waSale.no + ' — الصافي ' + P.money(waB.net) + ' ' + waCur + ' — ' + (S.settings.shopName || 'سوفت دريمز ستور');
                var waFile = 'SoftDreams-Invoice-' + String(waSale.no || '').replace(/[^0-9A-Za-z._-]/g, '') + '.pdf';
                window.Android.shareInvoicePdf(waHtml, waFile, waPhone, waCap, (P.invMargin ? P.invMargin() : 10));
                return;
              } catch (e) {
                finished = true; clearTimeout(timer);
                P.toast('المشاركة ما اشتغلتش على الجهاز ده — هيفتح واتساب بالنص');
              }
            }
            P.toast('مفيش إرسال PDF على الجهاز ده — هيتفتح واتساب بالنص');
          }
          var s5 = S.sales.filter(function (x) { return x.id === (r && r.id); })[0];
          if (s5) P.shareInvoice(s5);
        }
        else if (a === 'confirmPay') {
          var pv2 = document.getElementById('payAmt');
          postCurrentSale(S.ui.payMethod || 'cash', pv2 ? num(pv2.value) : null);
        }
        else if (a === 'saveInvoice') {
          if (!S.ui.cart.length) { P.toast('الفاتورة فاضية — ضيف صنف الأول'); return; }
          postCurrentSale(S.ui.payMethod || 'cash', null);
        }
        else if (a === 'paycash') { S.ui.payMethod = 'cash'; render(); }
        else if (a === 'paycredit') { S.ui.payMethod = 'credit'; render(); }
        else if (a === 'otherpay') { openSaveInvoice(); }
        else if (a === 'saveandprint') {
          if (!S.ui.cart.length) { P.toast('الفاتورة فاضية — ضيف صنف الأول'); return; }
          S.ui.printAfter = true; postCurrentSale(S.ui.payMethod || 'cash', null);
        }
        else if (a === 'cancelinvoice') {
          if (!S.ui.cart.length) { P.toast('الفاتورة فاضية'); return; }
          P.sheet({ title: 'تلغي الفاتورة؟', text: 'هترجع لصفر وكل السطور تتمسح. مفيش حاجة اتسجلت في الحسابات.', options: [
            { label: 'أيوه، الغِ الفاتورة', fn: function () { S.ui.cart = []; S.ui.disc = 0; S.ui.q = ''; S.ui.customer = ''; S.ui.phone = ''; S.ui.no = ''; render(); P.toast('الفاتورة اتلغت'); } }
          ] });
        }
        else if (a === 'shareinvoice') {
          var s3 = S.sales.filter(function (x) { return x.id === (r && r.id); })[0];
          if (!s3) return;
          var txt = 'فاتورة ' + s3.no + '\n' + s3.lines.map(function (l) { return l.name + ' × ' + l.qty + ' = ' + money(l.price * l.qty); }).join('\n') + '\nالإجمالي: ' + money(s3.total) + ' ' + (S.settings.currency || 'ج.م');
          P.shareText(txt);
        }
        else if (a === 'delinvoice') {
          P.sheet({ title: 'تمسح الفاتورة؟', text: 'الكمية هترجع للمخزون والحسابات هتتعدل.', options: [{ label: 'امسح', fn: function () {
            P.delSale(r.id); go('#/invoices'); P.toast('اتمسحت');
          } }] });
        }
      });
    });
    if (r.name === 'backups') loadBackups();
    if (r.name === 'import') bindImport();
    var yc = document.getElementById('yClose');
    if (yc && !yc.__b) {
      yc.__b = 1;
      yc.addEventListener('change', function () { S.settings.closeDate = yc.value.trim() || '12-31'; P.save(['settings']); render(); });
    }
    var rf = document.getElementById('rFrom'), rt = document.getElementById('rTo');
    if (rf && !rf.__b) {
      rf.__b = 1;
      rf.addEventListener('change', function () { S.ui.from = rf.value; render(); });
      rt.addEventListener('change', function () { S.ui.to = rt.value; render(); });
    }
    document.querySelectorAll('[data-rquick]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var k = b.getAttribute('data-rquick'), d = new Date();
        S.ui.to = P.todayISO();
        if (k === 'week') d.setDate(d.getDate() - 6);
        if (k === 'month') d.setDate(d.getDate() - 29);
        S.ui.from = P.todayISO(d);
        render();
      });
    });
    var fi = document.getElementById('fileImages'), fc = document.getElementById('fileCamera');
    if (fi && !fi.__b) {
      fi.__b = 1;
      fi.onchange = function () { pickPhoto(fi.files); fi.value = ''; };
      fc.onchange = function () { pickPhoto(fc.files); fc.value = ''; };
    }
    var cn = document.getElementById('cName'), cp = document.getElementById('cPhone');
    if (cn && !cn.__b) {
      cn.__b = 1;
      cn.addEventListener('input', function () {
        S.ui.customer = cn.value;
        var c = S.customers.filter(function (x) { return x.name === cn.value; })[0];
        if (c && c.phone && !S.ui.phone) { S.ui.phone = c.phone; var cp2 = document.getElementById('cPhone'); if (cp2) cp2.value = c.phone; }
      });
      cp.addEventListener('input', function () { S.ui.phone = cp.value; });
    }
    var uRoleSel = document.getElementById('uRole');
    if (uRoleSel && !uRoleSel.__b) {
      uRoleSel.__b = 1;
      uRoleSel.addEventListener('change', function () {
        var box = document.getElementById('uPerms');
        if (box) box.style.display = uRoleSel.value === 'custom' ? 'block' : 'none';
      });
    }
    document.querySelectorAll('[data-utoggle]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var u = P.userById(b.getAttribute('data-utoggle'));
        if (!u) return;
        P.setUser(u.id, { active: u.active === false });
        render();
      });
    });
    document.querySelectorAll('[data-upass]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var id = b.getAttribute('data-upass');
        var inp = document.getElementById('up_' + id);
        var pw = inp ? inp.value : '';
        if (pw.length < 4) { P.toast('كلمة السر 4 حروف على الأقل'); return; }
        P.setUserPassword(id, pw).then(function () { render(); P.toast('اتغيرت كلمة السر'); });
      });
    });
    document.querySelectorAll('[data-udel]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var id = b.getAttribute('data-udel');
        var u = P.userById(id);
        P.sheet({ title: 'تمسح ' + (u ? u.name : '') + '؟', text: 'المستخدم هيتشال، لكن الفواتير اللي عملها بتفضل باسمه.', options: [
          { label: 'امسح', fn: function () { P.deleteUser(id); render(); P.toast('اتمسح'); } }] });
      });
    });
    document.querySelectorAll('[data-adv]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var id = b.getAttribute('data-adv');
        var inp = document.getElementById('adv_' + id);
        var amt = num(inp && inp.value);
        if (!(amt > 0)) { P.toast('اكتب مبلغ السلفة'); return; }
        P.addAdvance(id, amt, P.todayISO(), '', 'cash');
        render(); P.toast('اتصرفت سلفة ' + money(amt));
      });
    });
    var pmEl = document.getElementById('payMonth');
    if (pmEl && !pmEl.__b) { pmEl.__b = 1; pmEl.addEventListener('change', function () { S.ui.payMonth = pmEl.value; render(); }); }
    document.querySelectorAll('[data-payslip]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var id = b.getAttribute('data-payslip');
        var rec = S.payroll.filter(function (x) { return x.id === id; })[0];
        if (!rec) return;
        askPrinter('invoice', function (pid) { P.printHTML(P.payslipHTML(rec), 'system'); });
      });
    });
    document.querySelectorAll('[data-payvoid]').forEach(function (b) {
      if (b.__b) return; b.__b = 1;
      b.addEventListener('click', function () {
        var id = b.getAttribute('data-payvoid');
        P.sheet({ title: 'إلغاء بند راتب', text: 'هيفضل مسجل ومعلّم ملغي، والقيد العكسي بيتسجل في الدفاتر.', input: { label: 'السبب', value: '', type: 'text' }, options: [
          { label: 'الغِ', fn: function (val) { P.voidPayroll(id, val); render(); P.toast('اتلغى'); } }] });
      });
    });
    document.querySelectorAll('.payAbs, .payDed, .payAdv').forEach(function (el) {
      if (el.__b) return; el.__b = 1;
      el.addEventListener('input', function () {
        var row = el.closest('[data-prow]');
        if (!row) return;
        var id = row.getAttribute('data-prow');
        var d = P.payrollDraft(S.ui.payMonth || P.todayISO().slice(0, 7)).filter(function (x) { return x.employeeId === id; })[0];
        if (!d) return;
        var c = P.payrollCalc({ employeeId: id, base: d.base, workDays: d.workDays,
          absenceDays: num(row.querySelector('.payAbs').value), otherDeduction: num(row.querySelector('.payDed').value),
          advanceRecovered: num(row.querySelector('.payAdv').value), additions: 0 });
        var netEl = row.querySelector('.payNet');
        if (netEl) netEl.textContent = money(c.net) + ' ' + (S.settings.currency || 'ج.م');
      });
    });
    var sqEl = document.getElementById('sq');
    if (sqEl && !sqEl.__b) {
      sqEl.__b = 1;
      sqEl.addEventListener('input', function () {
        S.ui.sq = sqEl.value;
        clearTimeout(sqEl.__t);
        sqEl.__t = setTimeout(function () {
          var pos = sqEl.selectionStart;
          render();
          var again = document.getElementById('sq');
          if (again) { again.focus(); try { again.setSelectionRange(pos, pos); } catch (e) { } }
        }, 220);
      });
      sqEl.addEventListener('change', function () {
        var p = P.productByCode(sqEl.value);
        if (p) { S.ui.sq = p.name; render(); }
      });
    }
    var q = document.getElementById('q');
    if (q && !q.__b) {
      q.__b = 1;
      q.addEventListener('input', function () {
        S.ui.q = q.value;
        clearTimeout(q.__t);
        q.__t = setTimeout(function () {
          var pos = q.selectionStart;
          render();
          var again = document.getElementById('q');
          if (again) { again.focus(); try { again.setSelectionRange(pos, pos); } catch (e) { } }
        }, 260);
      });
      q.addEventListener('change', function () {
        var p = P.productByCode(q.value);
        if (p) { S.ui.q = ''; addToCart(p.id); }
      });
    }
  }

  function pickPhoto(files) {
    if (!files || !files.length) return;
    if (S.ui.logoPick) {
      S.ui.logoPick = false;
      P.compressSquare(files[0], function (full, thumb) {
        P.putImage(full, thumb).then(function (key) { S.settings.logo = key; P.save(['settings']); render(); P.toast('اتغير اللوجو'); });
      });
      return;
    }
    var r = parse();
    var p = r.name === 'product' && r.id && r.id !== 'new' ? P.productById(r.id) : null;
    SDProductPhoto.prepare(files[0]).then(function(im){return P.putImage(im.url,im.thumb).then(function(key){
      if(!P.can('editProduct')||parse().name!=='product'||parse().id!==r.id)return;
      if(!p){S.ui.newPhoto=key;render();P.toast(im.small?'الصورة دي صغيرة ('+im.width+'×'+im.height+') وهتبان مبكسلة لو اتكبّرت. هات النسخة الأصلية الكبيرة لو تقدر.':'الصورة جاهزة. دوس حفظ الصنف.');return;}
      if(P.productById(p.id)!==p)return;
      var updated=Object.assign({},p,{image:key,updatedAt:Date.now()});
      return P.commitProduct(updated,null,false).then(function(saved){if(saved){render();P.toast(im.small?'الصورة اتحفظت، بس أصلها صغير ('+im.width+'×'+im.height+') وهتبان مبكسلة لو اتكبّرت.':'الصورة اتحفظت بجودة عالية.');}});
    });}).catch(function(){P.toast('الصورة ما اتحفظتش. اختار ملف تاني أو راجع المساحة.');});
  }

  function saveProduct(r,button){
    var name=v('pName').trim(),id=r&&r.id&&r.id!=='new'?r.id:null, original=id?P.productById(id):null;
    if(!name){P.toast('اكتب اسم المنتج');return;}
    function amount(id,max){var str=v(id).trim(),n=Number(str);if(!str)return null;if(!Number.isFinite(n)||n<0||n>max)throw Error(id);return n;}
    var price,p2,p3,qty,min,tax,cost;
    try{price=amount('pPrice',1e9);p2=amount('pPrice2',1e9);p3=amount('pPrice3',1e9);qty=original&&Number(v('pQty'))===P.qtyOf(original)?null:amount('pQty',1e9);min=amount('pMin',1e9);tax=amount('pTax',100);cost=amount('pCost',1e9);}catch(e){P.toast('راجع الأرقام والضريبة في بيانات المنتج.');return;}
    if(price===null){P.toast('اكتب سعر البيع للمنتج.');return;}
    var barcode=v('pBarcode').trim(), other=barcode&&P.productByCode(barcode);
    if(other&&(!original||other.id!==original.id)){P.toast('الباركود ده مستخدم لصنف تاني');return;}
    var expiry=v('pExpires').trim();if(expiry&&!/^\d{4}-\d{2}-\d{2}$/.test(expiry)){P.toast('راجع تاريخ الانتهاء');return;}
    var brand=(v('pBrand')||'').trim();
    var p=Object.assign({id:'p'+P.uid(12),openQty:0,cost:0,createdAt:Date.now()},original||{}, {name:name,barcode:barcode,brand:brand,description:v('pDesc').trim(),model:v('pModel').trim(),price:Math.round(price*100)/100,price2:p2,price3:p3,minQty:min,expiryDate:expiry||null,taxPct:tax,unit:v('pUnit').trim()||'قطعة',category:v('pCategory').trim(),updatedAt:Date.now()});
    if(!brand)delete p.brand;
    if(document.getElementById('pCost')&&PRODUCT_COST_ENABLED&&P.can('seeCost')&&cost!==null)p.cost=cost;
    if(!id&&S.ui.newPhoto)p.image=S.ui.newPhoto;
    var inBuy=!id&&S.ui.buyNew;button.disabled=true;
    P.commitProduct(p,inBuy?null:qty,!id).then(function(saved){button.disabled=false;if(!saved)return;
      if(!id)S.ui.newPhoto=null;
      if(S.ui.quick){S.ui.quick=false;addToCart(saved.id);go('#/pos');P.toast('اتضاف للفاتورة');return;}
      if(inBuy){S.ui.buyNew=false;var q=num(S.ui.buyQty)||qty,c=v('pCost').trim()||S.ui.buyCost||saved.cost;
        var draft=S.ui.pdraft||(S.ui.pdraft={supplier:'',lines:[]});if(q>0)draft.lines.push({productId:saved.id,name:saved.name,qty:q,cost:num(c)});
        S.ui.buyName=q>0?'':saved.name;S.ui.buyQty='';S.ui.buyCost=q>0?'':String(c||'');go('#/buy');P.toast(q>0?'اتضاف لفاتورة الشراء':'اتحفظ الصنف');return;
      }
      go('#/stock');0;
    });
  }

  function findProductByName(nm) {
    var q = String(nm || '').trim().toLowerCase();
    if (!q) return null;
    for (var i = 0; i < S.products.length; i++) {
      var p = S.products[i];
      if (String(p.name || '').trim().toLowerCase() === q) return p;
      if (String(p.barcode || '').trim() === String(nm).trim()) return p;
    }
    return null;
  }
  function addPurchaseLine() {
    var nm = v('bProdName'), q = num(v('bQty')), c = num(v('bCost'));
    var p = findProductByName(nm);
    if (!p) {
      S.ui.buyName = String(nm || '').trim();
      S.ui.buyQty = v('bQty'); S.ui.buyCost = v('bCost');
      render();
      P.toast(S.ui.buyName ? 'الصنف ده مش موجود — اضغط «إضافة صنف»' : 'اكتب اسم الصنف أو اختاره');
      return;
    }
    if(!Number.isFinite(q)||q<=0){P.toast('اكتب كمية أكبر من صفر');return;}
    if(!Number.isFinite(c)||c<0){P.toast('راجع سعر الشراء');return;}
    S.ui.pdraft.lines.push({productId:p.id,name:p.name,qty:q,cost:v('bCost').trim()!==''?c:num(p.cost)});
    S.ui.pdraft.supplier = v('bSupplier');
    S.ui.pdraft.taxPct = v('bTax').trim() === '' ? null : num(v('bTax'));
    S.ui.buyName = ''; S.ui.buyQty = ''; S.ui.buyCost = '';
    render();
  }

  function savePurchase(button){
    var draft=S.ui.pdraft;
    if(!draft||!draft.lines.length||P.busy())return;
    var pur={id:'u'+P.uid(12),date:P.todayISO(),ts:Date.now(),supplier:(v('bSupplier')||draft.supplier||'').trim(),lines:draft.lines,taxPct:num(v('bTax')||0)};
    button.disabled=true;
    P.commitPurchase(pur).then(function(doc){button.disabled=false;if(!doc)return;
      S.ui.pdraft={supplier:'',lines:[]};render();P.toast('اتسجلت '+doc.no+' واتضافت للمخزون');
    });
  }

  function printerForm(idx) {
    var ps = S.settings.printers;
    var p = idx >= 0 ? ps[idx] : { id: 'pr' + P.uid(8), name: '', model: '', conn: 'bluetooth', paper: '58x40', kind: 'label' };
    var el = document.getElementById('sheet');
    el.innerHTML = '<div class="sheet"><h3>' + (idx >= 0 ? 'تعديل طابعة' : 'طابعة جديدة') + '</h3>' +
      '<div class="field"><label>الاسم</label><input autocomplete="off" id="prName" value="' + esc(p.name) + '" placeholder="مثال: طابعة الملصقات"></div>' +
      '<div class="field"><label>الموديل</label><input autocomplete="off" id="prModel" value="' + esc(p.model || '') + '" placeholder="مثال: Xprinter XP-365B"></div>' +
      '<div class="field"><label>العنوان</label><input autocomplete="off" id="prAddr" dir="ltr" value="' + esc(p.addr || '') + '" placeholder="192.168.1.50:9100"><div class="hint">لطابعة الشبكة: IP:PORT. لطابعة البلوتوث: سيبها فاضية وهتختار الجهاز من تحت.</div></div>' +
      '<div class="field"><label>التوصيل</label><select id="prConn">' +
      [['bluetooth', 'بلوتوث'], ['usb', 'USB'], ['network', 'شبكة']].map(function (c) { return '<option value="' + c[0] + '"' + (p.conn === c[0] ? ' selected' : '') + '>' + c[1] + '</option>'; }).join('') + '</select></div>' +
      '<div class="field"><label>مقاس الورق</label><select id="prPaper">' +
      [['a4', 'A4'], ['80', 'حراري 80mm'], ['58', 'حراري 58mm'], ['58x40', 'ملصق 58×40'], ['40x30', 'ملصق 40×30']].map(function (c) { return '<option value="' + c[0] + '"' + (p.paper === c[0] ? ' selected' : '') + '>' + c[1] + '</option>'; }).join('') + '</select></div>' +
      '<div class="field"><label>تستخدم في</label><select id="prKind">' +
      [['invoice', 'فواتير'], ['label', 'ملصقات باركود'], ['both', 'الاتنين']].map(function (c) { return '<option value="' + c[0] + '"' + (p.kind === c[0] ? ' selected' : '') + '>' + c[1] + '</option>'; }).join('') + '</select></div>' +
      '<button class="btn btn-gold btn-block" id="prSave">حفظ</button>' +
      '<button class="btn btn-ghost btn-block" style="margin-top:8px" id="prCancel">إلغاء</button></div>';
    el.hidden = false;
    document.getElementById('prCancel').addEventListener('click', P.closeSheet);
    document.getElementById('prSave').addEventListener('click', function () {
      p.name = v('prName').trim() || 'طابعة';
      p.model = v('prModel').trim();
      p.conn = v('prConn');
      p.addr = v('prAddr').trim();
      p.paper = v('prPaper');
      p.kind = v('prKind');
      if (idx < 0) ps.push(p); else ps[idx] = p;
      if (!S.settings.defInvoice && p.kind !== 'label') S.settings.defInvoice = p.id;
      if (!S.settings.defLabel && p.kind !== 'invoice') S.settings.defLabel = p.id;
      P.save(['settings']); P.closeSheet(); render(); 0;
    });
  }

  /* where the back arrow goes from each screen */
  function backTarget(r) {
    if (r.name === 'home') return null;
    if (r.name === 'pay') return '#/pos';
    if (r.name === 'help') return (location.hash.indexOf('#/help/') === 0) ? '#/help' : '#/';
    if (r.name === 'return') return '#/invoice/' + r.id;
    if (r.name === 'pret') return '#/buy';
    if (r.name === 'quote') return '#/quotes';
    if (r.name === 'customer') return '#/customers';
    if (r.name === 'year') return '#/yearclose';
    if(r.name==='product')return '#/stock';
    if(['stock','categorynew','count','prices','import'].includes(r.name))return '#/inventory';
    if (r.name === 'invoice') return '#/invoices';
    return '#/';
  }

  function goBack() {
    var r = parse();
    var to = backTarget(r);
    if (!to) { if (history.length > 1) history.back(); else go('#/'); return; }
    go(to);
  }
  UI.back = goBack;
  UI.askBackupPass = askBackupPass;

  /* زرار الرجوع في الموبايل: شيت → يقفله، شاشة فرعية → اللي قبلها، تاب → الرئيسية، الرئيسية → خروج */
  window.__onBack = function () {
    try {
      if (P.busy()) return true;
      var sheet = document.getElementById('sheet');
      if (sheet && !sheet.hidden && (sheet.innerHTML || '').length) { closeRawSheet(); return true; }
      var r = parse();
      if (!P.unlocked()) return false;
      if (r.name === 'home') {
        if (S.ui.cart && S.ui.cart.length) {
          P.sheet({ title: 'في فاتورة مفتوحة', text: 'عايز تخرج من البرنامج؟ الفاتورة المفتوحة هتتشال ومش هتتسجل.',
            options: [
              { label: 'أيوه، اخرج', fn: function () { if (window.Android && window.Android.exitApp) window.Android.exitApp(); } },
              { label: 'رجعني للفاتورة', fn: function () { go('#/pos'); } }
            ] });
          return true;
        }
        return false;
      }
      if (MAIN_TABS.indexOf(r.name) >= 0) { go('#/'); return true; }
      go(navPrev());
      return true;
    } catch (e) { return false; }
  };

  var hiddenAt=0;document.addEventListener('visibilitychange',function(){if(document.visibilityState==='hidden')hiddenAt=Date.now();else if(hiddenAt && Date.now()-hiddenAt>300000){P.lockApp();P.closeSheet();render();}});
  /* فحص التحديث في الخلفية بعد ما البرنامج يقوم — لو مفيش نت أو مفيش تحديث، مفيش أي إزعاج */
  /* فحص الحسابات الأسبوعي: بيشتغل لوحده كل 7 أيام ويسيب نتيجته في شاشة التدقيق */
  setTimeout(function () {
    try {
      var last = (S.settings && S.settings.auditAuto && S.settings.auditAuto.at) || '';
      var days = 999;
      if (last) { try { days = Math.round((new Date(P.todayISO() + 'T00:00:00') - new Date(last + 'T00:00:00')) / 86400000); } catch (e) { days = 999; } }
      if (days >= 7 && P.ready()) {
        var res = P.auditAll();
        S.settings.auditAuto = { at: P.todayISO(), issues: (res && res.findings ? res.findings.length : 0) };
        P.save(['settings']);
        if (CUR === 'audit') render();
      }
    } catch (e) { }
  }, 12000);

  setTimeout(function () {
    try {
      P.updatePending().then(function (rec) {
        if (rec) { window.__updBadge = 'التحديث ' + (rec.name || rec.ver) + ' جاهز — مستني فتحة جديدة'; if (CUR === 'home') render(); return; }
        P.updateCheck().then(function (r) {
          if (r && r.state === 'new') {
            window.__updBadge = 'نسخة جديدة ' + (r.info.name || r.info.ver) + ' متاحة';
            if (CUR === 'home' && !document.querySelector('.sheet-wrap:not([hidden])')) render();
          }
        });
      });
    } catch (e) { }
  }, 7000);

  UI.init();
})();

/* sync.js */
/* Soft Dreams POS — sync with Firestore, offline first.
   Local storage is the source of truth while the shop works. Every document is
   pushed after the sale is already saved, so a dead connection can never stop a
   sale. Books live under pos_* collections, which the rules restrict to the
   owner's uid; every request carries the manager session's id token. */
(function () {
  'use strict';
  var PROJ = 'soft-dreams-store';
  var BASE = 'https://firestore.googleapis.com/v1/projects/' + PROJ + '/databases/(default)/documents/';
  var ST='pos.syncState';

  function S() { return window.POS.S; }
  function P() { return window.POS; }
  function j(k, d) { try { var v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } }
  function js(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { } }

  var COLS = [
    { key: 'products', fs: 'pos_products', mutable: true },
    { key: 'customers', fs: 'pos_customers', mutable: true },
    { key: 'sales', fs: 'pos_sales', mutable: false },
    { key: 'ledger', fs: 'pos_ledger', mutable: false },
    { key: 'purchases', fs: 'pos_purchases', mutable: false },
    { key: 'purchaseReturns', fs: 'pos_purchase_returns', mutable: false },
    { key: 'returns', fs: 'pos_returns', mutable: false },
    { key: 'expenses', fs: 'pos_expenses', mutable: false },
    { key: 'quotes', fs: 'pos_quotes', mutable: true },
    { key: 'shifts', fs: 'pos_shifts', mutable: true },
    { key: 'vouchers', fs: 'pos_vouchers', mutable: false }
  ];

  var busy=false;
  function list(key){return Array.isArray(S()[key])?S()[key]:[];}
  function serial(o){return JSON.stringify(o);}
  function signature(o){
    var str=serial(o), x=2166136261,y=0;
    for(var i=0;i<str.length;i++){x=Math.imul(x^str.charCodeAt(i),16777619);y=(Math.imul(31,y)+str.charCodeAt(i))|0;}
    return str.length+':'+(x>>>0)+':'+(y>>>0);
  }
  function request(url,tok,method,body){
    var c=new AbortController(), timer=setTimeout(function(){c.abort();},12000);
    var h={Authorization:'Bearer '+tok}; if(body)h['Content-Type']='application/json';
    return fetch(url,{method:method||'GET',headers:h,body:body,signal:c.signal}).then(function(r){
      if(!r.ok){var e=Error('HTTP '+r.status);e.status=r.status;throw e;}
      return r.json();
    }).finally(function(){clearTimeout(timer);});
  }
  function decode(d){
    var id=decodeURIComponent(String(d.name||'').split('/').pop());
    var f=d.fields||{}, tomb=!!(f.deleted&&f.deleted.booleanValue);
    if(!id||typeof d.updateTime!=='string')throw Error('remote shape');
    var data=tomb?null:JSON.parse((f.data||{}).stringValue||'null');
    if(!tomb&&(!data||data.id!==id))throw Error('remote id');
    return {id:id,version:d.updateTime,data:data};
  }
  function pull(tok,coll){
    var rows=[], tokens=new Set(), ids=new Set();
    function page(p){
      if(p && tokens.has(p))throw Error('repeated page');if(p)tokens.add(p);
      return request(BASE+coll+'?pageSize=300'+(p?'&pageToken='+encodeURIComponent(p):''),tok).then(function(r){
        if(r.documents&&!Array.isArray(r.documents))throw Error('remote page');
        (r.documents||[]).forEach(function(d){var row=decode(d);if(ids.has(row.id))throw Error('duplicate remote id');ids.add(row.id);rows.push(row);});
        return r.nextPageToken?page(r.nextPageToken):rows;
      });
    }
    return page('');
  }
  function put(tok,coll,o,base){
    var cond=base?'currentDocument.updateTime='+encodeURIComponent(base):'currentDocument.exists=false';
    return request(BASE+coll+'/'+encodeURIComponent(o.id)+'?'+cond,tok,'PATCH',JSON.stringify({fields:{
      data:{stringValue:serial(o)},stamp:{integerValue:String(Number(o.updatedAt||o.ts||o.createdAt)||0)},deleted:{booleanValue:false}
    }}));
  }
  function token(){
    var t=P().sessionToken();if(t)return Promise.resolve(t);
    var s=S().session;
    if(!s||s.role!=='manager'||!P().sessionValid()||!s.refreshToken||!window.SDAuth)return Promise.resolve('');
    return SDAuth.refresh(s.refreshToken).then(function(r){if(!r||!P().managerUnlocked()||S().session!==s)return '';P().setSessionToken(r);return r.idToken;});
  }
  function syncNow(opts){
    opts=opts||{};
    if(busy||P().busy())return Promise.resolve({skipped:true});
    if(!P().managerUnlocked()||!P().ready()||S().settings.syncOn===false)return Promise.resolve({disabled:true});
    if(!navigator.onLine)return Promise.resolve({offline:true});
    busy=true;
    var prev=P().readSyncMeta(), meta=Object.create(null), merged=Object.create(null), sends=[];
    var pushed=0,pulled=0,conflicts=0,errs=[];
    COLS.forEach(function(c){meta[c.key]=Object.assign(Object.create(null),prev[c.key]||{});});
    var session=S().session;
    function stillManaging(){return P().managerUnlocked()&&S().session===session&&!P().busy();}
    return token().then(function(tok){
      if(!tok)return {needAuth:true};
      return COLS.reduce(function(work,c){return work.then(function(all){
        if(!stillManaging())throw Error('المزامنة اتوقفت أثناء شغل البرنامج');
        return pull(tok,c.fs).then(function(rows){all[c.key]=rows;return all;});
      });},Promise.resolve(Object.create(null))).then(function(remote){
        if(!stillManaging())throw Error('المزامنة اتوقفت أثناء شغل البرنامج');
        COLS.forEach(function(c){
          var records=new Map(remote[c.key].map(function(x){return [x.id,x];}));
          var byId=new Map(list(c.key).map(function(x){return [x.id,x];}));
          var base=meta[c.key], changed=false, send=[];
          records.forEach(function(r,id){
            var here=byId.get(id), old=base[id];
            var rh=r.data?signature(r.data):null, lh=here?signature(here):null;
            function remember(){base[id]={v:r.version,h:rh};}
            if(lh===rh){remember();return;}
            if(!here && r.data && !old){byId.set(id,r.data);changed=true;pulled++;remember();return;}
            if(!old||!here){conflicts++;return;}
            var localChanged=lh!==old.h, remoteChanged=r.version!==old.v;
            if(localChanged&&remoteChanged){conflicts++;return;}
            if(remoteChanged){
              // Don't silently remove device data even if an older client wrote a tombstone.
              if(!r.data){conflicts++;return;}
              byId.set(id,r.data);changed=true;pulled++;remember();return;
            }
            if(localChanged)send.push([c,here,r.version,lh]);
          });
          byId.forEach(function(o,id){if(!records.has(id)){if(base[id]){conflicts++;return;}send.push([c,o,null,signature(o)]);}});
          if(changed)merged[c.key]=Array.from(byId.values());
          sends.push.apply(sends,send.slice(0,Math.min(200,opts.maxPush||200)));
        });
        return P().commitSync(merged,meta);
      }).then(function(saved){
        if(!saved)throw Error('المزامنة ما حفظتش الدفاتر المحلية');
        var sentMeta=Object.create(null);
        COLS.forEach(function(c){sentMeta[c.key]=Object.assign(Object.create(null),meta[c.key]);});
        return sends.reduce(function(work,row){return work.then(function(){
          if(!stillManaging()){if(!errs.includes('الإرسال اتوقف أثناء شغل البرنامج'))errs.push('الإرسال اتوقف أثناء شغل البرنامج');return;}
          var c=row[0], o=row[1], id=o.id;
          var now=list(c.key).find(function(x){return x.id===id;});
          if(!now||signature(now)!==row[3]){conflicts++;return;}
          return put(tok,c.fs,now,row[2]).then(function(doc){
            if(!doc.updateTime)throw Error('missing updateTime');
            sentMeta[c.key][id]={v:doc.updateTime,h:row[3]};pushed++;
          }).catch(function(e){if(e.status===409||e.status===412||e.status===400)conflicts++;else errs.push(c.fs+': '+e.message);});
        });},Promise.resolve()).then(function(){
          return pushed&&stillManaging()?P().commitSync({},sentMeta).then(function(ok){if(!ok)errs.push('المزامنة: تعذر حفظ سجل التغييرات');}):null;
        });
      }).then(function(){
        var res={pushed:pushed,pulled:pulled,conflicts:conflicts,errs:errs,at:Date.now()};
        js(ST,{pushed:pushed,pulled:pulled,conflicts:conflicts,at:res.at,err:errs.slice(0,3).join(' | ')});
        if(pulled&&P().managerUnlocked()&&window.UI)UI.render();return res;
      });
    }).catch(function(e){var error=String(e.message||e);js(ST,Object.assign(state(),{err:error}));return {error:error};}).finally(function(){busy=false;});
  }
  function state(){return j(ST,{pushed:0,pulled:0,conflicts:0,at:0,err:''});}
  function pendingCount(){
    var meta=P().readSyncMeta(),n=0;
    COLS.forEach(function(c){var base=meta[c.key]||{};list(c.key).forEach(function(o){var r=Object.prototype.hasOwnProperty.call(base,o.id)?base[o.id]:null;if(!r||r.h!==signature(o))n++;});});
    return n;
  }
  function autoSync() {
    if (localOwner()||!P().managerUnlocked()||!navigator.onLine) return;
    if (window.POS.role() !== 'manager') return;
    if (S().settings.syncOn === false) return;
    syncNow().catch(function () { });
  }

  window.SDSync = { syncNow: syncNow, state: state, pendingCount: pendingCount, autoSync: autoSync, cols: COLS };
  window.SDSync.hb = { tick: hbTick, flush: hbFlush, state: hbState, build: hbBuild };
  /* ---------- نبضة الجهاز (heartbeat) ----------
     بتتبعت للسيرفر كل شوية: إصدار التطبيق، إصدار قاعدة البيانات، آخر فحص صحة،
     آخر نسخة احتياطية ووقتها، العمليات المستنية للسيرفر، والجهاز متصل ولا لأ.
     الجهاز ليه معرّف عشوائي بيتولد مرة واحدة على الجهاز نفسه — مفيش IMEI ولا أي حاجة شخصية.
     البيع مش بيستنى النبضة: لو مفيش نت أو مفيش دخول، النبضة بتتحفظ في طابور وبتتبعت لما النت يرجع. */
  var HB_COL='pos_devices', HB_Q='pos.hbQueue', HB_S='pos.hbState', HB_ID='pos.deviceId',
      HB_MS=5*60*1000, HB_MAX=24, hbBusy=false;
  function hbGet(k,d){try{var v=localStorage.getItem(k);return v?JSON.parse(v):d;}catch(e){return d;}}
  function hbSet(k,v){try{localStorage.setItem(k,JSON.stringify(v));}catch(e){}}
  function hbDeviceId(){
    var id=hbGet(HB_ID,'');
    if(!id||typeof id!=='string'||id.length<8){id='dev-'+Date.now().toString(36)+'-'+Math.random().toString(36).slice(2,10);hbSet(HB_ID,id);}
    return id;
  }
  function hbBuild(){
    var P0=P(),S0=S(),bs={},st={},broken=[],counts={};
    try{bs=P0.backupState?P0.backupState():{};}catch(e){}
    try{st=state();}catch(e){}
    try{broken=P0.broken?P0.broken():[];}catch(e){}
    ['products','sales','customers','purchases','expenses','shifts','holds'].forEach(function(k){counts[k]=Array.isArray(S0[k])?S0[k].length:0;});
    var pending=-1;try{pending=pendingCount();}catch(e){}
    return {
      id:hbDeviceId(), at:new Date().toISOString(),
      app:{name:(P0.ver&&P0.ver.name)||'',code:(P0.ver&&P0.ver.code)||0},
      dbv:'pos-2', db:counts,
      health:{ok:!broken.length&&!P0.storeProblem(),broken:broken.slice(0,5),saves:(P0.saveFailures?P0.saveFailures():0)},
      backup:{hasPass:!!bs.hasPass,last:bs.last||'',today:bs.today||'',err:bs.err||''},
      sync:{pending:pending,at:st.at||0,err:st.err||'',conflicts:st.conflicts||0},
      online:(typeof navigator!=='undefined'?navigator.onLine!==false:true)
    };
  }
  function hbEnqueue(p){
    var q=hbGet(HB_Q,[]);if(!Array.isArray(q))q=[];
    q.push(p);if(q.length>HB_MAX)q=q.slice(q.length-HB_MAX);
    hbSet(HB_Q,q);return q.length;
  }
  function hbPush(rec){
    return token().then(function(tok){
      if(!tok)throw {code:'auth'};
      var url=BASE+HB_COL+'/'+encodeURIComponent(rec.id);
      var body=JSON.stringify({fields:{data:{stringValue:JSON.stringify(rec)}}});
      return request(url,tok,'PATCH',body);
    });
  }
  function hbFlush(){
    if(hbBusy)return Promise.resolve(false);
    if(typeof navigator!=='undefined'&&navigator.onLine===false)return Promise.resolve(false);
    var q=hbGet(HB_Q,[]);
    if(!Array.isArray(q)||!q.length)return Promise.resolve(false);
    hbBusy=true;
    function step(){
      var cur=hbGet(HB_Q,[]);
      if(!Array.isArray(cur)||!cur.length)return Promise.resolve(true);
      return hbPush(cur[0]).then(function(){
        var c=hbGet(HB_Q,[]);c.shift();hbSet(HB_Q,c);
        hbSet(HB_S,{at:Date.now(),ok:true,err:''});
        return step();
      }).catch(function(e){
        hbSet(HB_S,{at:Date.now(),ok:false,err:String((e&&(e.code||e.message))||e)});
        return false;
      });
    }
    return step().then(function(ok){hbBusy=false;return ok;}).catch(function(){hbBusy=false;return false;});
  }
  /* جلسة المالك اللي فتحت برقم سري محلية: مفيش توكن سيرفر، فمفيش فايدة من أي محاولة شبكة */
  function localOwner(){ return !!(S() && S().session && S().session.local); }
  function hbTick(){ if(localOwner())return; hbEnqueue(hbBuild()); hbFlush(); }
  function hbState(){
    var q=hbGet(HB_Q,[]);
    return {id:hbDeviceId(),queued:Array.isArray(q)?q.length:0,last:hbGet(HB_S,null)};
  }
  function hbStart(){
    setTimeout(hbTick,20000);
    setInterval(hbTick,HB_MS);
  }
  window.addEventListener('online',function(){setTimeout(hbTick,1200);});
  if(document.readyState==='complete')hbStart();else window.addEventListener('load',function(){setTimeout(hbStart,0);});


  window.addEventListener('online', function () { setTimeout(autoSync, 1500); });

})();

/* app.css */
(function(){try{var d=document,s=d.getElementById("bundle-css")||d.createElement("style");s.id="bundle-css";s.textContent="@font-face{font-family:'Cairo';font-weight:200 1000;font-display:swap;src:url('fonts/cairo-arabic.woff2') format('woff2');unicode-range:U+0600-06FF,U+0750-077F,U+FB50-FDFF,U+FE70-FEFC}\n@font-face{font-family:'Cairo';font-weight:200 1000;font-display:swap;src:url('fonts/cairo-latin.woff2') format('woff2');unicode-range:U+0000-00FF}\n:root{--navy:#12325E;--navy-2:#1D4FD8;--gold:#C8A24C;--gold-deep:#A9822F;--gold-light:#E7CE92;\n--cream:#FBF6EC;--cream-2:#F4EAD8;--card:#FFFFFF;--ink:#12325E;--muted:#7C8BA3;--line:rgba(11,32,56,.14);\n--shadow:0 6px 20px rgba(11,32,56,.09);--radius:18px;--nav-h:64px}\n*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}\nhtml,body{margin:0;padding:0}\nbody{font-family:'Cairo',system-ui,sans-serif;background:#FFFFFF;color:var(--ink);font-size:15px;line-height:1.6}\nbutton,input,select,textarea{font-family:inherit;font-size:inherit;color:inherit}\nbutton{border:0;background:none;cursor:pointer}\nimg{display:block;max-width:100%}\ninput,select,textarea{-webkit-appearance:none;appearance:none}\n#root{min-height:100vh;padding-bottom:calc(var(--nav-h) + env(safe-area-inset-bottom,0px))}\n#root.no-nav{padding-bottom:0}\n.topbar{position:sticky;top:0;z-index:30;background:#FFFFFF;border-bottom:1px solid var(--line);padding:12px 16px}\n.topbar .row{display:flex;align-items:center;gap:10px}\n.topbar img{width:38px;height:38px;border-radius:50%}\n.topbar b{font-size:14px;font-weight:800;color:var(--navy)}\n.topbar span{font-size:10px;color:var(--gold-deep);font-weight:700;display:block}\n.admin-hdr{background:linear-gradient(140deg,var(--navy-2),var(--navy));color:#FFFFFF;padding:16px 16px 14px;border-radius:0 0 22px 22px}\n.admin-hdr h1{margin:0;font-size:18px;font-weight:800}\n.admin-hdr .sub{font-size:11.5px;color:rgba(246,238,221,.62)}\n.sect{padding:12px 16px 0}\n.sect-head{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:0 0 8px;min-width:0;flex-wrap:wrap}\n.sect-head h2{min-width:0;flex:1 1 auto}\n.sect-head .mini{flex:0 0 auto;white-space:nowrap;max-width:100%}\n.sect-head h2{margin:0;font-size:15px;font-weight:800;color:var(--navy);display:flex;align-items:center;gap:7px}\n.sect-head h2 i{width:3px;height:15px;border-radius:2px;background:linear-gradient(180deg,var(--gold),var(--gold-deep))}\n.card{background:var(--card);border:1px solid var(--line);border-radius:16px;box-shadow:var(--shadow);padding:14px}\n.grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px}\n.grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px}\n.stat{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:12px;box-shadow:var(--shadow)}\n.stat b{display:block;font-size:17px;font-weight:800;color:var(--navy);direction:ltr;text-align:right}\n.stat span{font-size:10.5px;color:var(--muted);font-weight:700}\n.stat.gold{background:linear-gradient(140deg,var(--gold-light),var(--gold));border-color:transparent}\n.stat.gold b,.stat.gold span{color:#33240A}\n.stat.navy{background:linear-gradient(140deg,var(--navy-2),var(--navy));border-color:transparent}\n.stat.navy b{color:var(--gold-light)}.stat.navy span{color:rgba(251,243,226,.7)}\n.btn{display:flex;align-items:center;justify-content:center;gap:8px;border-radius:14px;padding:13px 16px;font-size:14px;font-weight:800;transition:transform .14s}\n.btn:active{transform:scale(.97)}\n.btn-gold{background:linear-gradient(140deg,var(--gold-light),var(--gold));color:#33240A;box-shadow:0 10px 24px rgba(200,162,76,.3)}\n.btn-primary{background:linear-gradient(140deg,var(--navy-2),var(--navy));color:#FFFFFF}\n.btn-ghost{background:#fff;border:1px solid var(--line);color:var(--navy)}\n.btn-danger{background:rgba(196,74,58,.12);color:#C44A3A}\n.btn-block{width:100%}\n.btn[disabled]{opacity:.45}\n.field{margin:10px 0}\n.field label{display:block;font-size:11.5px;font-weight:700;color:var(--muted);margin-bottom:6px}\n.field input,.field select,.field textarea{width:100%;border:1.5px solid var(--line);border-radius:12px;padding:12px;font-size:14px;background:#fff;outline:0}\n.field select{background-image:url(\"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='14' height='9' viewBox='0 0 14 9'><path d='M1 1l6 6 6-6' fill='none' stroke='%23C8A24C' stroke-width='2' stroke-linecap='round'/></svg>\");background-repeat:no-repeat;background-position:left 14px center;background-size:14px 9px;padding-left:38px}\n.field input:focus,.field select:focus,.field textarea:focus{border-color:var(--gold);box-shadow:0 0 0 3px rgba(200,162,76,.16)}\n.field .hint{font-size:11px;color:var(--muted);margin-top:5px}\n.tabbar{position:fixed;bottom:0;inset-inline:0;height:calc(var(--nav-h) + env(safe-area-inset-bottom,0px));padding-bottom:env(safe-area-inset-bottom,0px);\nbackground:rgba(255,253,248,.97);border-top:1px solid var(--line);display:flex;align-items:stretch;z-index:60;backdrop-filter:blur(8px)}\n.tabbar button{flex:1 1 0;min-width:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;font-size:10px;font-weight:800;color:#7C8BA3;position:relative}\n.tabbar button svg{width:21px;height:21px}\n.tabbar button.on{color:var(--navy)}\n.tabbar button.on::before{content:'';position:absolute;top:0;width:24px;height:2.5px;border-radius:2px;background:linear-gradient(90deg,var(--gold),var(--gold-light))}\n.tabbar .cnt{position:absolute;top:6px;margin-inline-start:22px;min-width:16px;height:16px;border-radius:8px;background:var(--gold-deep);color:#fff;font-size:10px;display:grid;place-items:center;padding:0 4px}\n.list{padding:0 16px 16px;display:flex;flex-direction:column;gap:10px}\n.row-item{display:flex;align-items:center;gap:12px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:12px;box-shadow:var(--shadow)}\n.row-item .info{flex:1;min-width:0}\n.row-item .info b{display:block;font-size:13.5px;font-weight:800;color:var(--ink);white-space:normal;overflow-wrap:anywhere;line-height:1.35}\n.row-item .info span{font-size:11px;color:var(--muted);font-weight:600}\n.row-item .amt{font-size:13.5px;font-weight:800;color:var(--gold-deep);direction:ltr;white-space:nowrap}\n.mini{width:34px;height:34px;border-radius:11px;display:grid;place-items:center;background:var(--cream-2);color:var(--navy)}\n.mini.red{background:rgba(196,74,58,.1);color:#C44A3A}\n.mini svg{width:17px;height:17px}\n.empty{padding:40px 24px;text-align:center}\n.empty h3{margin:0 0 6px;font-size:16px;font-weight:800;color:var(--navy)}\n.empty p{margin:0 0 16px;font-size:12.5px;color:var(--muted);line-height:1.8}\n.toast{position:fixed;bottom:calc(var(--nav-h) + 20px);inset-inline:24px;background:var(--navy);color:#FFFFFF;padding:12px 16px;border-radius:14px;\nfont-size:13px;font-weight:700;text-align:center;opacity:0;transform:translateY(10px);transition:all .22s;z-index:90;pointer-events:none}\n.toast.show{opacity:1;transform:translateY(0)}\n.sheet-wrap{position:fixed;inset:0;z-index:95;background:rgba(11,32,56,.46);display:flex;align-items:flex-end}\n.sheet{background:#FFFFFF;border:1px solid var(--line);width:100%;border-radius:24px 24px 0 0;padding:18px 18px calc(20px + env(safe-area-inset-bottom,0px));max-height:86vh;overflow:auto}\n.sheet h3{position:sticky;top:-18px;z-index:3;background:var(--card);margin:0 0 6px;padding:14px 0 8px;font-size:16px;font-weight:800;color:var(--navy);border-bottom:1px solid var(--line)}\n.sheet p{margin:0 0 14px;font-size:12.5px;color:var(--muted)}\n.sheet .opt{display:flex;align-items:center;gap:12px;width:100%;padding:14px;border-radius:14px;background:var(--cream-2);margin-bottom:8px;font-weight:700;font-size:13.5px;color:var(--ink)}\n.searchbox{display:flex;align-items:center;gap:8px;background:#fff;border:1.5px solid var(--line);border-radius:14px;padding:10px 12px}\n.searchbox input{border:0;outline:0;flex:1;background:transparent;font-size:14px}\n.searchbox svg{width:19px;height:19px;color:var(--gold-deep)}\n.pgrid{display:grid;grid-template-columns:1fr 1fr;gap:10px;padding:12px 16px}\n.pcard{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:12px;box-shadow:var(--shadow);text-align:right}\n.pcard b{display:block;font-size:13px;font-weight:800;color:var(--ink);line-height:1.4;min-height:36px}\n.pcard .pr{font-size:14px;font-weight:800;color:var(--gold-deep);direction:ltr;text-align:right;margin-top:4px}\n.pcard .st{font-size:10px;font-weight:800;color:#2E9E63}\n.pcard .st.low{color:#C44A3A}\n.cartline{display:flex;align-items:center;gap:10px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:10px}\n.cartline .info{flex:1;min-width:0}\n.cartline b{display:block;font-size:13px;font-weight:800}\n.cartline span{font-size:11px;color:var(--muted)}\n.qty{display:flex;align-items:center;border:1px solid var(--line);border-radius:10px;background:#fff;overflow:hidden}\n.qty button{width:30px;height:30px;display:grid;place-items:center;color:var(--navy);font-weight:800}\n.qty span{min-width:26px;text-align:center;font-size:13px;font-weight:800}\n.totals{background:linear-gradient(140deg,var(--navy-2),var(--navy));color:#E8EFFC;border-radius:18px;padding:16px;box-shadow:var(--shadow);overflow:hidden}\n.totals .r{display:flex;justify-content:space-between;align-items:baseline;gap:10px;font-size:13px;padding:3px 0;color:rgba(243,233,214,.75);min-width:0}\n.totals .r>span{min-width:0;overflow-wrap:anywhere;flex:0 1 auto}\n.totals .r>span:last-child,.totals .r>b{direction:ltr;unicode-bidi:isolate;white-space:nowrap;flex:0 0 auto}\n.totals .r.big{color:#FFFFFF;font-size:17px;font-weight:800;border-top:1px solid rgba(200,162,76,.3);margin-top:8px;padding-top:10px}\n.totals .r.big b{color:var(--gold-light)}\n.seg{display:flex;gap:6px;overflow-x:auto;padding:2px 0;scrollbar-width:none}\n.seg::-webkit-scrollbar{display:none}\n.seg button{flex:0 0 auto;padding:8px 14px;border-radius:11px;background:#fff;border:1px solid var(--line);font-size:12px;font-weight:800;color:var(--ink)}\n.seg button.on{background:var(--navy);color:var(--gold-light);border-color:var(--navy)}\n.note{background:rgba(200,162,76,.10);border:1px solid rgba(200,162,76,.28);border-radius:12px;padding:10px 12px;font-size:12px;color:#6B5A2E;line-height:1.7}\n.warn{background:rgba(196,74,58,.09);border:1px solid rgba(196,74,58,.28);border-radius:12px;padding:10px 12px;font-size:12px;color:#8E3327;line-height:1.7;margin-top:8px}\n.foot{padding:10px 16px 26px;text-align:center;font-size:10.5px;color:#AEB4BF;font-weight:700}\n/* print */\n#printArea{display:none}\n@media print{\n  body>*{display:none !important}\n  #printArea{display:block !important;font-family:'Cairo',sans-serif}\n  @page{margin:8mm}\n}\n.print-a4{width:190mm;color:#000}\n.print-58{width:52mm;font-size:11px}\n.print-80{width:72mm;font-size:11.5px}\n.print-a4 h2{margin:0 0 4px;font-size:18px}\n.print-head{text-align:center;border-bottom:1px dashed #999;padding-bottom:6px;margin-bottom:8px}\n.print-table{width:100%;border-collapse:collapse;font-size:11.5px}\n.print-table th,.print-table td{border-bottom:1px dotted #bbb;padding:3px 2px;text-align:right}\n.print-table th{background:#f2f2f2;font-weight:800}\n.print-total{display:flex;justify-content:space-between;font-weight:800;margin-top:6px;font-size:13px}\n.barcode-wrap{text-align:center;margin-top:6px}\n.barcode-wrap canvas{max-width:100%}\n.label{display:inline-block;text-align:center;padding:2px}\n\n.sheet-wrap[hidden]{display:none}\n.sheet{scroll-padding-bottom:160px;padding-bottom:calc(24px + env(safe-area-inset-bottom,0px))}\n.sheet .opt{display:block;text-align:right;line-height:1.5}\n.sheet .opt.danger{background:#FBEDEA;color:#8E3327}\n.opt-sub{display:block;font-size:11px;font-weight:700;color:#5C6573;margin-top:3px}\n.sheet .opt.danger .opt-sub{color:#8E3327}\n.line-sum{font-size:13px;font-weight:800;color:var(--navy);background:var(--cream-2);border-radius:10px;padding:10px;text-align:center;margin:2px 0 10px}\n.info-list{border:1.5px solid var(--line);border-radius:12px;overflow:hidden;margin-top:8px;background:#fff}\n.info-row{display:flex;justify-content:space-between;gap:10px;padding:10px 12px;font-size:12.5px;border-top:1px solid var(--line)}\n.info-row:first-child{border-top:0}\n.info-row span{color:var(--muted);font-weight:700}\n.info-row b{color:var(--navy);font-weight:800;text-align:left;overflow-wrap:anywhere}\n.qs-input{width:100%;border:1.5px solid var(--line);border-radius:12px;padding:12px;font-size:14px;font-family:inherit;background:#fff;outline:0;margin:4px 0 10px}\n.qs-input:focus{border-color:var(--gold)}\n.qs-res{max-height:52vh;overflow:auto}\n.qs-res .opt{width:100%;margin-bottom:6px}\n.date-field{width:100%;height:46px;border:1.5px solid var(--line);border-radius:10px;background:#fff;font-size:14px;font-weight:800;color:var(--navy);font-family:inherit;letter-spacing:.6px;direction:ltr;cursor:pointer}\n.cal-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:6px 0 10px}\n.cal-head b{font-size:14px;font-weight:800;color:var(--navy)}\n.cal-head .mini.next{transform:scaleX(-1)}\n.cal-days,.cal-grid{display:grid;grid-template-columns:repeat(7,1fr);gap:4px}\n.cal-days span{text-align:center;font-size:10.5px;color:var(--muted);font-weight:800;height:20px;line-height:20px;display:block}\n.cal-day{height:40px;border-radius:10px;border:1px solid var(--line);background:#fff;font-weight:800;font-size:13px;color:var(--navy);font-family:inherit}\n.cal-day.today{border-color:var(--gold-deep)}\n.cal-day.on{background:var(--navy);color:#F2F6FD;border-color:var(--navy)}\n.cal-day.off{opacity:.32}\n.cal-pad{height:40px}\n.cal-foot{display:flex;gap:8px;margin-top:14px}\n.cal-foot .btn{flex:1}\n.tabbar[hidden]{display:none}\n.pthumb{aspect-ratio:1/1;border-radius:12px;overflow:hidden;background:var(--cream-2);margin-bottom:8px}\n.pthumb img{width:100%;height:100%;object-fit:cover;display:block}\n.pthumb.ph{background:radial-gradient(120% 100% at 30% 0%,#FFF8EA,#EFE1C8)}\n.simg{width:48px;height:48px;border-radius:12px;overflow:hidden;background:var(--cream-2);flex:0 0 auto}\n.simg img{width:100%;height:100%;object-fit:cover}\n.imgbox{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:10px}\n.imgbox img{width:100%;border-radius:10px;aspect-ratio:1/1;object-fit:cover;max-height:220px}\n.imgempty{aspect-ratio:2/1;display:grid;place-items:center;color:var(--muted);font-size:12px;background:var(--cream-2);border-radius:10px}\nhtml[data-theme=\"black\"]{--navy:#141414;--navy-2:#1E1E1E;--gold:#C9A227;--gold-deep:#8A6A12;--gold-light:#E8D08A;--cream:#FAF6EC;--cream-2:#F1E9D8;--card:#FFFCF5;--ink:#1A1A1A;--muted:#78726A;--line:rgba(20,20,20,.12)}\nhtml[data-theme=\"green\"]{--navy:#0F3B2E;--navy-2:#14503E;--gold:#C9A96A;--gold-deep:#7E6224;--gold-light:#E6D6AC;--cream:#F7F4EA;--cream-2:#EDE8D8;--card:#FFFFFF;--ink:#12271F;--muted:#6E7A72;--line:rgba(15,59,46,.12)}\nhtml[data-theme=\"burgundy\"]{--navy:#4A1220;--navy-2:#5C1A2B;--gold:#D4AF6A;--gold-deep:#8C6222;--gold-light:#EBD3A2;--cream:#FBF3EE;--cream-2:#F1E2DA;--card:#FFFCF9;--ink:#2A0E16;--muted:#7E6A70;--line:rgba(74,18,32,.12)}\nhtml[data-theme=\"silver\"]{--navy:#1F2328;--navy-2:#2A2F36;--gold:#B9BFC7;--gold-deep:#5F6771;--gold-light:#E2E6EB;--cream:#F5F5F2;--cream-2:#E8E8E3;--card:#FFFFFF;--ink:#1B1F24;--muted:#6F767E;--line:rgba(31,35,40,.12)}\nhtml[data-font=\"tajawal\"] body,html[data-font=\"tajawal\"] button,html[data-font=\"tajawal\"] input,html[data-font=\"tajawal\"] select,html[data-font=\"tajawal\"] textarea{font-family:'Tajawal','Cairo',sans-serif}\nhtml[data-font=\"almarai\"] body,html[data-font=\"almarai\"] button,html[data-font=\"almarai\"] input,html[data-font=\"almarai\"] select,html[data-font=\"almarai\"] textarea{font-family:'Almarai','Cairo',sans-serif}\n.set-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;padding:0 0 6px}\n.set-card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:10px;display:flex;flex-direction:column;gap:7px;box-shadow:var(--shadow)}\n.set-card.on{border-color:var(--gold);box-shadow:0 0 0 2px rgba(200,162,76,.22)}\n.set-dots{display:flex;gap:5px}.set-dots i{width:16px;height:16px;border-radius:5px;display:block;border:1px solid rgba(0,0,0,.08)}\n.set-name{font-size:11.5px;font-weight:800;color:var(--ink);display:flex;justify-content:space-between}\n.font-row{width:100%;background:var(--card);border:1px solid var(--line);border-radius:13px;padding:11px 13px;display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;box-shadow:var(--shadow)}\n.font-row.on{border-color:var(--gold);box-shadow:0 0 0 2px rgba(200,162,76,.2)}\n.font-row b{font-size:15px;color:var(--ink)}.font-row span{font-size:10.5px;color:var(--muted)}\n.print-head h2{color:var(--navy)}\n.print-table th{background:color-mix(in srgb,var(--gold) 22%,#fff);color:var(--navy)}\n.print-total:last-of-type span:last-child{color:var(--gold-deep)}\n\n/* help + voice/scan */\n.helpbtn{width:30px;height:30px;border-radius:10px;display:grid;place-items:center;background:rgba(200,162,76,.14);color:var(--gold);border:1px solid rgba(200,162,76,.45);flex:none}\n.helpbtn svg{width:16px;height:16px}\n.sbtn{width:32px;height:32px;border-radius:10px;display:grid;place-items:center;background:var(--cream-2);color:var(--navy);flex:none}\n.sbtn svg{width:17px;height:17px;color:var(--navy)}\n.mrow svg{width:18px;height:18px;flex:none;color:var(--gold-deep)}\n\n/* \u0627\u0644\u0628\u062d\u062b \u0628\u0627\u0644\u0635\u0648\u062a */\n.vbar{height:10px;border-radius:6px;background:var(--line);overflow:hidden;margin:12px 0 6px}\n.vbar i{display:block;height:100%;width:3%;background:linear-gradient(90deg,var(--gold-light),var(--gold-deep));transition:width .09s linear}\n.vbar-wait i{width:35%;animation:vwait 1.1s ease-in-out infinite}\n@keyframes vwait{0%{margin-left:-35%}100%{margin-left:100%}}\n.vhint2{font-size:11.5px;color:var(--muted);font-weight:700;text-align:center;margin-bottom:10px}\n\n/* Launch hub: native Soft Dreams colours, browser reading order matches Arabic. */\n.pos-home-bar{display:grid;grid-template-columns:52px 1fr 52px;align-items:center;direction:ltr;min-height:72px;padding:0 12px;background:var(--navy);color:#fff;box-shadow:0 3px 9px #0b20381c}\n.pos-home-bar h1{margin:0;text-align:center;direction:rtl;color:#fff;font-size:clamp(19px,5vw,22px);font-family:Tahoma,Arial,system-ui,sans-serif;font-weight:700}\n.pos-bar-button{border:0;background:none;color:#f3dca9;min-height:48px;display:grid;place-items:center;padding:9px}\n.pos-bar-button svg{width:29px;height:29px}\n.pos-home-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px;padding:11px 10px 25px;direction:rtl}\n.pos-home-tile{min-width:0;min-height:clamp(145px,45vw,193px);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;padding:14px 6px;border:1px solid #dedbd2;border-radius:17px;box-shadow:0 2px 4px #1424390b;background:#fff;color:var(--navy);font:inherit;font-size:clamp(17px,5.5vw,22px);font-weight:800;cursor:pointer}\n.pos-home-tile:active{background:#f8f0df;border-color:#c59d51}\n.pos-home-tile:focus-visible,.pos-bar-button:focus-visible{outline:3px solid #ad822a;outline-offset:-3px}\n.pos-home-icon{display:grid;place-items:center;width:64px;height:64px;border-radius:20px;background:#f7ecd5;color:#80601e}\n.pos-home-icon svg{width:42px;height:42px}\n.pos-home-tile:nth-child(4n+1) .pos-home-icon,.pos-home-tile:nth-child(4n+4) .pos-home-icon{background:#ecf1f7;color:#143a62}\n.pos-return-link{width:100%;border:0;text-align:right;font:inherit}.pos-return-link svg{width:21px}\n@media(prefers-reduced-motion:reduce){#splash{transition:none!important}}\n.pos-home-grid{max-width:760px;margin-inline:auto}\n\n.pos-product-form{padding:12px 14px 30px;max-width:680px;margin-inline:auto}\n.pos-product-form .field{margin-bottom:9px}.pos-product-form .field label{font-size:13px;font-weight:800;color:var(--navy);margin-bottom:3px}\n.pos-product-form .field input,.pos-product-form .field textarea{width:100%;min-width:0;min-height:44px;border:1.5px solid #c9b587;background:white;border-radius:11px;padding:7px 10px}\n.pos-product-form .field input:focus,.pos-product-form .field textarea:focus{outline:2px solid #ab842d;outline-offset:1px}\n.pos-product-form .field textarea{height:68px;resize:vertical}\n.pos-product-scan{display:grid;grid-template-columns:98px minmax(0,1fr);gap:7px}.pos-product-scan button{padding:5px 9px;min-height:44px}.pos-product-scan svg{width:18px;height:18px}\n.pos-product-prices{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px}.pos-product-prices input{text-align:center;font-variant-numeric:tabular-nums}.pos-products-price-help{margin:-7px 0 12px}\n.pos-product-save{margin-top:11px}.pos-product-extra{margin-top:12px;padding:8px 10px;border:1px solid #e1d5bb;background:#fff;border-radius:11px}.pos-product-extra summary{font-size:13px;font-weight:800;min-height:32px;cursor:pointer}\n\n.pos-inventory-list{padding:16px 12px 28px;max-width:680px;margin:auto;display:grid;gap:10px}.pos-inventory-row{min-height:68px;display:flex;align-items:center;gap:11px;background:#fff;border:1px solid #e3d8be;border-radius:10px;padding:8px 11px;text-align:right;font-weight:800;color:var(--navy);font-size:16px}.pos-inventory-row span{display:grid;place-items:center;width:38px;height:38px;flex:none;border-radius:10px;background:#f8eed7;color:#78591c}.pos-inventory-row svg{width:23px;height:23px}.pos-inventory-row:focus-visible{outline:2px solid #a6802a;outline-offset:2px}\n\n.pos-product-form .imgbox img{object-fit:contain;aspect-ratio:auto;height:auto;max-height:240px}\n\n.sd-zoom-open{display:block;width:100%;height:100%;padding:0;position:relative;touch-action:pan-x pan-y}\n.sd-zoom-label{display:inline-flex;align-items:center;gap:5px;position:absolute;inset-inline-start:12px;bottom:12px;background:var(--navy);color:#fff;border-radius:999px;font-size:12px;font-weight:800;padding:7px 11px}\n.sd-zoom-label svg{width:15px;height:15px}\n.sd-zoom{position:fixed;inset:0;z-index:2147483000;display:flex;flex-direction:column;background:#0b2038;color:#fff;overscroll-behavior:contain}\n.sd-zoom-bar{padding:max(10px,env(safe-area-inset-top)) 14px 10px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:14px;font-weight:800}\n.sd-zoom-bar button,.sd-zoom-controls button{background:#22425d;color:#fff;border-radius:12px;min-height:44px;min-width:44px;padding:0 12px;font-weight:800}\n.sd-zoom-bar button{font-size:26px;line-height:1}\n.sd-zoom-stage{flex:1;min-height:0;overflow:hidden;display:flex;align-items:center;justify-content:center;background:#07192c;touch-action:none;user-select:none;overscroll-behavior:contain}\n.sd-zoom-stage img{display:block;max-width:none;max-height:none;flex:none;pointer-events:none;user-select:none;transform-origin:center}\n.sd-zoom-controls{padding:10px 12px max(12px,env(safe-area-inset-bottom));text-align:center;font-size:13px}\n.sd-zoom-controls>div{display:flex;justify-content:center;gap:8px;margin-bottom:6px}\n.sd-zoom-controls button:disabled{opacity:.55}.sd-zoom-controls small{color:#eadbb9}\n.sd-zoom-open{overflow:hidden}.sd-frame-scale{display:grid;gap:3px;font-weight:700;font-size:12px;margin-top:8px}.sd-frame-scale label{display:flex;justify-content:space-between}.sd-frame-mini{display:flex;justify-content:space-between;font-size:10px;font-weight:700;color:var(--muted);margin-top:1px}.sd-frame-scale input{width:100%;accent-color:var(--gold-deep);height:30px}.sd-frame-trim{border-radius:10px;background:var(--cream-2);padding:7px 10px;font-size:11px;font-weight:800;min-height:38px}\n.sd-zoom-controls>div{flex-wrap:wrap}.sd-zoom-controls button{white-space:nowrap}\n.pos-photo-open{width:100%;padding:0}.pos-photo-open img{object-fit:contain}\n\n/* \u0642\u0627\u0626\u0645\u0629 \u2630: \u0645\u062c\u0645\u0648\u0639\u0627\u062a \u0648\u0623\u064a\u0642\u0648\u0646\u0627\u062a \u0648\u0645\u0642\u0627\u0633\u0627\u062a \u0644\u0645\u0633 \u0645\u0631\u064a\u062d\u0629 */\n.mg{padding:4px 14px 26px}\n.mg-h{font-size:11px;font-weight:800;color:var(--gold-deep);padding:14px 6px 6px}\n.mg-list{background:var(--card);border:1px solid var(--line);border-radius:16px;overflow:hidden;box-shadow:var(--shadow);margin-bottom:10px}\n.mrow{display:flex;align-items:center;gap:12px;width:100%;min-height:52px;padding:10px 14px;font:inherit;font-size:13.5px;font-weight:700;color:var(--ink);background:none;border:0;border-bottom:1px solid var(--line);text-align:start;cursor:pointer}\n.mrow:last-child{border-bottom:0}\n.mrow svg{width:20px;height:20px;flex:none;color:var(--gold-deep)}\n.mrow span{flex:1;min-width:0;overflow-wrap:anywhere}\n.mrow.gold{color:var(--gold-deep)}\n.mrow:active{background:var(--cream-2)}\n\n/* \u062d\u0642\u0648\u0644 \u0627\u0644\u062a\u0627\u0631\u064a\u062e \u0648\u0627\u0644\u0631\u0642\u0645 \u0641\u064a \u0627\u0644\u0641\u0627\u062a\u0648\u0631\u0629: \u062a\u0628\u0627\u0646 \u0643\u0627\u0645\u0644\u0629 \u0639\u0644\u0649 360 \u0648390 */\n.grid2 input[type=date],#sDate{width:100%;min-width:0;direction:ltr;text-align:right;font-variant-numeric:tabular-nums;padding-inline:10px}\n#sNo{direction:ltr;text-align:right;letter-spacing:.3px}\n.grid2{min-width:0}\n\n/* \u0634\u0627\u0634\u0629 \u0627\u0644\u0628\u064a\u0639: \u0628\u062d\u062b \u0628\u064a\u0636\u064a\u0641 \u0633\u0637\u0631 \u0644\u0644\u0641\u0627\u062a\u0648\u0631\u0629\u060c \u0648\u0627\u0644\u0641\u0627\u062a\u0648\u0631\u0629 \u0647\u064a \u0627\u0644\u0634\u0627\u0634\u0629 */\n.reslist{display:flex;flex-direction:column;gap:8px}\n.resrow{display:flex;align-items:center;gap:9px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:9px 10px;font-family:inherit;text-align:right;width:100%;min-height:56px}\n.rthumb{width:40px;height:40px;border-radius:10px;overflow:hidden;flex:0 0 auto;background:#F1E7D6;display:flex;align-items:center;justify-content:center;color:#B9A98F}\n.rthumb img{width:100%;height:100%;object-fit:cover;display:block}\n.rthumb.ph svg{width:18px;height:18px}\n.rname{flex:1 1 auto;min-width:0;font-size:12.5px;font-weight:800;white-space:normal;overflow-wrap:anywhere;line-height:1.35;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}\n.rprice{font-size:11.5px;font-weight:800;color:var(--navy);direction:ltr;unicode-bidi:isolate;flex:0 0 auto}\n.av{font-size:10px;font-weight:800;padding:3px 7px;border-radius:8px;flex:0 0 auto;white-space:nowrap}\n.av.ok{color:#1F7A4D;background:rgba(31,122,77,.12)}\n.av.off{color:#6B7280;background:rgba(107,114,128,.12)}\n.hint-n{font-size:10.5px;font-weight:800;color:var(--muted)}\n.ilines{display:flex;flex-direction:column;gap:8px}\n.iline{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:10px}\n.iline-top{display:flex;align-items:center;justify-content:space-between;gap:8px}\n.iline-top b{font-size:13px;font-weight:800;min-width:0;white-space:normal;overflow-wrap:anywhere;line-height:1.35;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}\n.ldel{border:0;background:rgba(196,74,58,.10);color:#C44A3A;width:36px;height:36px;border-radius:10px;display:flex;align-items:center;justify-content:center;flex:0 0 auto}\n.ldel svg{width:16px;height:16px}\n.iline-fields{display:flex;align-items:flex-end;gap:8px;margin-top:8px;flex-wrap:wrap}\n.lf{flex:1 1 78px;min-width:0;display:flex;flex-direction:column;gap:3px}\n.lf span{font-size:10px;font-weight:800;color:var(--muted)}\n.lf input{width:100%;border:1.5px solid var(--line);border-radius:10px;padding:8px;font-size:13px;background:#fff;outline:0;text-align:center}\n.lf input:focus{border-color:var(--gold);box-shadow:0 0 0 3px rgba(200,162,76,.16)}\n.ltot{flex:1 1 104px;min-width:0;display:flex;flex-direction:column;gap:3px}\n.ltot span{font-size:10px;font-weight:800;color:var(--muted)}\n.ltot b{font-size:13px;font-weight:800;color:var(--navy);direction:ltr;unicode-bidi:isolate;white-space:nowrap}\n.inv-empty{padding:26px 18px}\n.inv-empty h3{font-size:15px}\n\n/* \u0634\u0627\u0634\u0629 \u0627\u0644\u0645\u0628\u064a\u0639\u0627\u062a \u0639\u0644\u0649 \u062a\u0631\u062a\u064a\u0628 \u0628\u0631\u0646\u0627\u0645\u062c\u0647 \u0627\u0644\u0645\u0631\u062c\u0639\u064a: \u0647\u064a\u062f\u0631\u060c \u0631\u0642\u0645 \u0648\u062a\u0627\u0631\u064a\u062e\u060c \u0623\u062f\u0648\u0627\u062a\u060c \u062c\u062f\u0648\u0644\u060c \u0634\u0631\u064a\u0637 \u0625\u062c\u0645\u0627\u0644\u064a \u062b\u0627\u0628\u062a */\n.sale-hdr{display:flex;align-items:center;gap:10px;background:var(--navy);color:#E8EFFC;padding:10px 12px;position:sticky;top:0;z-index:6}\n.sale-hdr b{flex:1;text-align:center;font-size:16px;font-weight:800}\n.sale-hdr .mini{background:rgba(255,255,255,.12);color:#F2F6FD}\n.sale-meta{display:flex;gap:8px;padding:10px 12px 0}\n.sm-field{flex:1 1 0;min-width:0;display:flex;flex-direction:column;gap:3px}\n.sm-field span{font-size:10.5px;font-weight:800;color:var(--muted)}\n.sm-field input{width:100%;border:1.5px solid var(--line);border-radius:10px;padding:9px;font-size:13.5px;background:#fff;outline:0;font-weight:800;color:var(--navy);caret-color:var(--gold-deep)}\n.sm-field input[type=date]{height:46px;min-width:0;padding:8px 6px;font-size:13px;direction:ltr;text-align:center}\n.sm-field input:focus{border-color:var(--gold);box-shadow:0 0 0 3px rgba(200,162,76,.16)}\n.sm-field input::placeholder{color:#9AA3B2;font-weight:700}\n.sale-tools{display:flex;align-items:center;gap:6px;padding:10px 12px}\n.sale-tools .tool{width:42px;height:42px;border-radius:10px;border:1.5px solid var(--line);background:#fff;color:var(--navy);display:flex;align-items:center;justify-content:center;flex:0 0 auto}\n.sale-tools .tool svg{width:19px;height:19px}\n.tool-q{flex:1 1 auto;min-width:0;border:1.5px solid var(--line);border-radius:10px;padding:10px;font-size:13px;background:#fff;outline:0}\n.sale-res{padding:0 12px 6px;display:flex;flex-direction:column;gap:6px}\n.sale-none{font-size:12px;font-weight:700;color:var(--muted);padding:10px 2px}\n.sale-table{margin:0 12px;border:1.5px solid var(--line);border-radius:12px;background:#fff;overflow:hidden}\n.sale-thead{display:grid;grid-template-columns:minmax(0,1fr) 36px 48px 52px 56px;gap:3px;background:#EFE6D6;padding:7px 6px;font-size:11px;font-weight:800;color:var(--navy)}\n.sale-thead span{text-align:center}\n.sale-thead span:first-child{text-align:right}\n.sale-empty{padding:26px 16px;text-align:center;font-size:12.5px;font-weight:700;color:var(--muted);line-height:1.9}\n.sale-tr{display:grid;grid-template-columns:minmax(0,1fr) 36px 48px 52px 56px;gap:3px;align-items:center;padding:4px 6px;border-top:1px solid var(--line);min-height:0}\n.st-name{display:flex;align-items:center;gap:3px;min-width:0}\n.st-open{background:none;border:0;padding:2px 4px;margin:0;flex:1 1 auto;min-width:0;text-align:right;font-family:inherit;color:var(--navy);display:flex;align-items:center;gap:5px;cursor:pointer;overflow:hidden}\n.st-bc{display:block;font-size:10px;font-weight:700;color:var(--muted);direction:ltr;text-align:right;margin-top:1px;overflow-wrap:anywhere}\n.st-disc{display:block;font-size:10px;font-weight:800;color:#8E3327;margin-top:1px}\n.st-open b{font-size:12px;font-weight:800;min-width:0;flex:1 1 auto;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;line-height:1.3;display:block}\n.st-disc{font-style:normal;font-size:10px;font-weight:800;color:#C44A3A;flex:0 0 auto}\n.st-ic{border:0;background:rgba(11,32,56,.07);color:var(--navy);width:19px;height:19px;border-radius:6px;\n  display:flex;align-items:center;justify-content:center;flex:0 0 auto;padding:0}\n.st-ic svg{width:12px;height:12px}\n.st-ic.danger{background:rgba(196,74,58,.10);color:#C44A3A}\n.st-in{width:100%;min-width:0;border:1px solid var(--line);border-radius:7px;padding:3px 2px;font-size:11.5px;text-align:center;background:#fff;outline:0}\n.st-tot{font-size:12px;font-weight:800;color:var(--navy);text-align:center;direction:ltr;unicode-bidi:isolate}\n.sale-foot-tools{display:flex;gap:8px;padding:10px 12px calc(var(--barh,61px) + 16px)}\n.sale-foot-tools .btn{flex:1}\n.sale-totalbar{position:fixed;inset-inline:0;bottom:calc(var(--nav-h) + env(safe-area-inset-bottom,0px));display:flex;align-items:center;gap:6px;background:var(--navy);color:#E8EFFC;padding:8px 8px;z-index:46;flex-wrap:nowrap}\n.stb-label{font-size:12.5px;font-weight:800;white-space:nowrap}\n.stb-box{background:#F2F6FD;color:var(--navy);border-radius:8px;padding:8px 10px;font-size:clamp(13px,4.6vw,17px);font-weight:900;min-width:0;flex:0 1 auto;text-align:center;direction:ltr;white-space:nowrap}\n.stb-box.small{font-size:12.5px;min-width:62px;padding:6px 8px;background:rgba(246,238,221,.85)}\n.stb-cur{font-size:11.5px;font-weight:800;opacity:.85;white-space:nowrap}\n.stb-go{margin-inline-start:auto;width:auto;min-width:72px;padding:0 12px;gap:6px;font-size:12.5px;font-weight:900;font-family:inherit;border-radius:12px;border:0;background:var(--gold);color:var(--navy);display:flex;align-items:center;justify-content:center;flex:0 0 auto}\n.stb-go svg{width:18px;height:18px}\n.stb-go span{white-space:nowrap}\n\n.ldel{width:24px;height:19px;border-radius:7px;flex:0 0 auto}\n.ldel svg{width:14px;height:14px}\n.sale-foot-tools .bic{display:inline-flex;align-items:center;margin-inline-end:5px}\n.sale-foot-tools .bic svg{width:14px;height:14px}\n.on-sale .toast{bottom:calc(var(--nav-h) + 74px)}\n.sale-totalbar{padding:9px 12px}\n.stb-box{min-width:88px}\n.stb-label2{font-size:10.5px;font-weight:800;opacity:.75;white-space:nowrap}\n.sale-cust{margin:10px 12px 0;display:flex;flex-direction:column;gap:8px}\n.sc-row{display:flex;gap:8px}\n.sc-row input{flex:1;min-width:0;border:1.5px solid var(--line);border-radius:10px;padding:9px;font-size:12.5px;background:#fff;outline:0}\n.sc-btns{display:flex;gap:8px}\n.sc-btns .btn{flex:1;font-size:12px;padding:10px}\n\n.period-line{font-size:11.5px;color:var(--muted);font-weight:800;margin-top:6px}\n.sale-foot-tools .btn{flex:1}\n\n/* ---------- \u0627\u0644\u0642\u0627\u0626\u0645\u0629 \u0627\u0644\u062c\u0627\u0646\u0628\u064a\u0629 \u0641\u064a \u0634\u0627\u0634\u0629 \u0627\u0644\u0628\u064a\u0639 ---------- */\n.dscrim{position:fixed;inset:0;background:rgba(11,32,56,.42);z-index:95}\n.drawer{position:fixed;top:0;bottom:0;inset-inline-end:0;width:min(78vw,290px);background:var(--card,#fff);z-index:96;\n  box-shadow:-14px 0 34px rgba(11,32,56,.22);overflow-y:auto;padding-bottom:calc(18px + env(safe-area-inset-bottom,0px))}\n.drw-h{display:flex;align-items:center;justify-content:space-between;padding:14px 14px 10px;border-bottom:1px solid var(--line,#DCE7FB)}\n.drw-h b{font-size:15px;color:var(--navy,#12325E)}\n.drw-sec{font-size:11.5px;font-weight:800;color:var(--gold-deep,#8A6A1F);padding:14px 16px 6px}\n.drw-row{display:flex;align-items:center;gap:10px;width:100%;background:none;border:0;padding:12px 16px;font:inherit;\n  font-size:13px;font-weight:700;color:var(--navy,#12325E);text-align:start}\n.drw-row svg{width:18px;height:18px;flex:0 0 auto;color:var(--gold-deep,#8A6A1F)}\n.drw-row:active{background:rgba(200,162,76,.12)}\n\n/* \u0627\u0644\u0639\u0645\u064a\u0644 \u0627\u0644\u0645\u062e\u062a\u0627\u0631 \u0639\u0644\u0649 \u0634\u0627\u0634\u0629 \u0627\u0644\u0628\u064a\u0639 */\n.sale-who{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:8px 12px 0;\n  background:rgba(200,162,76,.14);border:1px solid rgba(200,162,76,.35);border-radius:12px;padding:7px 10px;\n  font-size:12px;font-weight:800;color:var(--navy)}\n.sale-who span{display:flex;align-items:center;gap:6px}\n.sale-who svg{width:16px;height:16px;color:var(--gold-deep)}\n.sale-who i{font-style:normal;font-weight:700;color:var(--muted)}\n.sale-who .mini{width:26px;height:26px;border-radius:8px;background:rgba(255,255,255,.7);border:0;display:grid;place-items:center}\n.sale-who .mini svg{width:14px;height:14px;color:var(--navy)}\n\n/* \u0632\u0631 \u062e\u064a\u0627\u0631\u0627\u062a \u0627\u0644\u0633\u0637\u0631 + \u0645\u0624\u0634\u0631 \u0627\u0644\u0636\u063a\u0637 \u0627\u0644\u0645\u0637\u0648\u0644 */\n.st-acts{display:flex;flex-direction:row;gap:2px;flex:0 0 auto;align-items:center;justify-content:flex-end}\n.st-menu{border:0;background:rgba(11,32,56,.07);color:var(--navy);width:24px;height:19px;border-radius:7px;\n  display:flex;align-items:center;justify-content:center;flex:0 0 auto}\n.st-menu svg{width:12px;height:12px}\n.st-open{position:relative;overflow:hidden;border-radius:8px}\n.st-open.holding{background:rgba(196,74,58,.10)}\n.st-open.holding::after{content:'';position:absolute;inset-inline-start:0;bottom:0;height:3px;width:100%;\n  background:#C44A3A;transform-origin:right center;animation:holdbar 3s linear forwards}\n@keyframes holdbar{from{transform:scaleX(0)}to{transform:scaleX(1)}}\n\n/* \u062e\u0635\u0645 \u0627\u0644\u0641\u0627\u062a\u0648\u0631\u0629 \u0641\u064a \u0634\u0631\u064a\u0637 \u0627\u0644\u0625\u062c\u0645\u0627\u0644\u064a */\n.stb-disc{border:1px solid rgba(200,162,76,.6);background:rgba(255,255,255,.14);color:#F2F6FD;font:inherit;\n  font-size:11px;font-weight:800;padding:6px 9px;border-radius:10px;margin-inline-end:6px;flex:0 0 auto}\n.stb-disc.on{background:linear-gradient(135deg,var(--gold),var(--gold-light));color:#0F3AA8;border-color:transparent}\n\n/* \u0623\u0631\u0642\u0627\u0645 \u0627\u0644\u062e\u0635\u0645 \u0628\u062a\u0627\u062e\u062f \u0633\u0637\u0631 \u062a\u0627\u0646\u064a \u0628\u062f\u0644 \u0645\u0627 \u062a\u0632\u0642 \u0632\u0631 \u0627\u0644\u062d\u0641\u0638 \u0628\u0631\u0629 \u0627\u0644\u0634\u0627\u0634\u0629 */\n.stb-figs{display:flex;flex-wrap:wrap;align-items:center;gap:2px 8px;flex:1 1 auto;min-width:0}\n.stb-row{display:inline-flex;align-items:center;gap:4px;white-space:nowrap;flex:0 0 auto}\n.stb-acts{display:flex;align-items:center;gap:6px;flex:0 0 auto;margin-inline-start:auto}\n.stb-disc{flex:0 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.stb-go{flex:0 0 auto;min-width:126px;justify-content:center;margin-inline-start:0}\n/* \u0644\u0648 \u0641\u064a\u0647 \u062e\u0635\u0645: \u0627\u0644\u0623\u0631\u0642\u0627\u0645 \u062a\u0627\u062e\u062f \u0633\u0637\u0631 \u0644\u0648\u062d\u062f\u0647\u0627 \u0641\u0648\u0642\u060c \u0648\u0632\u0631 \u0627\u0644\u062d\u0641\u0638 \u064a\u0641\u0636\u0644 \u0628\u0639\u0631\u0636\u0647 \u0643\u0627\u0645\u0644 \u0639\u0644\u0649 \u0627\u0644\u0633\u0637\u0631 \u0627\u0644\u0644\u064a \u062a\u062d\u062a\u0647\u0627 */\n.sale-totalbar.has-disc{flex-direction:column;align-items:stretch;gap:6px}\n.sale-totalbar.has-disc .stb-figs{flex:0 0 auto;width:100%;justify-content:flex-start}\n.sale-totalbar.has-disc .stb-acts{width:100%;margin-inline-start:0}\n.sale-totalbar.has-disc .stb-disc{flex:1 1 auto}\n.on-sale #root{padding-bottom:calc(var(--nav-h) + var(--barh,61px) + 12px + env(safe-area-inset-bottom,0px))}\n\n/* ---- \u0627\u0644\u0641\u0648\u0627\u062a\u064a\u0631 \u0627\u0644\u0645\u0639\u0644\u0642\u0629 ---- */\n.holds-strip{display:flex;align-items:center;gap:8px;padding:6px 12px;overflow-x:auto;background:#FFF9EC;border-bottom:1px solid rgba(200,162,76,.35)}\n.hold-new{flex:0 0 auto;border:1px solid rgba(200,162,76,.75);background:#fff;color:#7A5A12;font:inherit;font-size:11.5px;font-weight:800;padding:6px 10px;border-radius:11px}\n.hold-chips{display:flex;gap:6px;flex:0 0 auto}\n.hold-chip{display:inline-flex;align-items:stretch;border:1px solid rgba(200,162,76,.5);background:#fff;border-radius:11px;overflow:hidden}\n.hc-main{display:flex;flex-direction:column;align-items:flex-start;gap:1px;border:0;background:transparent;font:inherit;padding:5px 8px;color:var(--ink);text-align:right}\n.hc-main b{font-size:11px;font-weight:800}\n.hc-main i{font-size:10.5px;font-style:normal;color:var(--muted);font-weight:700}\n.hc-main u{font-size:10px;text-decoration:none;color:#7A5A12;font-weight:700}\n.hc-x{display:inline-flex;align-items:center;justify-content:center;border:0;border-inline-start:1px solid rgba(200,162,76,.35);background:transparent;color:#B08A3A;padding:0 6px}\n.hc-x svg{width:12px;height:12px}\n/* ---- \u0633\u0637\u0631 \u0627\u0644\u062e\u0635\u0645 \u0641\u064a \u0634\u0631\u064a\u0637 \u0627\u0644\u0625\u062c\u0645\u0627\u0644\u064a ---- */\n.stb-dline{display:inline-flex;align-items:center;gap:3px;border:1px solid rgba(255,255,255,.35);background:rgba(196,74,58,.22);color:#FFE7E3;font:inherit;font-size:10.5px;font-weight:800;padding:2px 6px;border-radius:8px;white-space:nowrap}\n.stb-dline b{font-size:11px;direction:ltr}\n.stb-dline i{font-style:normal;font-size:9.5px;opacity:.8}\n\n/* ================= \u062b\u0644\u0627\u062b \u062a\u062e\u0637\u064a\u0637\u0627\u062a \u0641\u0627\u062a\u0648\u0631\u0629 ================= */\n.paper{background:#fff;color:#000;box-sizing:border-box}\n.paper.p58{width:52mm}\n.paper.p80{width:72mm}\n.paper.pA4{width:190mm}\n.p-copy{text-align:center;font-size:9px;font-weight:800;border:1px solid #000;padding:1px 5px;margin:3px auto;display:table}\n.p-foot{text-align:center;font-size:9.5px;margin-top:5px;white-space:pre-wrap}\n.p-wallet{border:1px dashed #000;padding:3px;text-align:center;font-size:10px;margin-top:4px}\n.p-wallet b{display:block;font-size:13px;letter-spacing:1px;direction:ltr}\n\n/* 58 \u0645\u0645 */\n.p58{font-size:10.5px;line-height:1.45}\n.p58-head{text-align:center}\n.p58-logo{width:22mm;height:auto;object-fit:contain;margin:0 auto 3px;display:block}\n.p58-shop{font-size:13px;font-weight:800}\n.p58-sm{font-size:9.5px}\n.p58-hr{border-top:1px dashed #000;margin:4px 0}\n.p58-row{display:flex;justify-content:space-between;gap:6px;font-size:10.5px}\n.p58-item{margin:3px 0}\n.p58-nm{font-weight:800;font-size:10.5px}\n.p58-cust{font-size:10px;margin-top:2px}\n.p58-grand{display:flex;justify-content:space-between;align-items:baseline;border-top:1px solid #000;border-bottom:1px solid #000;padding:3px 0;margin:4px 0;font-size:12px;font-weight:800}\n.p58-thanks{text-align:center;font-size:9.5px;margin-top:5px;font-weight:700}\n\n/* 80 \u0645\u0645 */\n.p80{font-size:11px;line-height:1.5}\n.p80-head{text-align:center}\n.p80-logo{width:26mm;height:auto;object-fit:contain;margin:0 auto 4px;display:block}\n.p80-shop{font-size:15px;font-weight:800}\n.p80-sm{font-size:10px}\n.p80-title{text-align:center;font-size:12px;font-weight:800;border-top:1px dashed #000;border-bottom:1px dashed #000;padding:2px 0;margin:4px 0}\n.p80-meta{display:flex;justify-content:space-between;font-size:10px}\n.p80-cust{font-size:10.5px;margin-top:3px}\n.p80-table{width:100%;border-collapse:collapse;font-size:10.5px;margin-top:5px}\n.p80-table th{border-bottom:1px solid #000;font-weight:800;padding:2px 1px;text-align:right}\n.p80-table td{border-bottom:1px dotted #999;padding:2px 1px;text-align:right}\n.p80-tots{margin-top:5px;border-top:1px dashed #000;padding-top:3px}\n.p80-row{display:flex;justify-content:space-between;font-size:10.5px}\n.p80-grand{display:flex;justify-content:space-between;font-weight:800;font-size:13px;border-top:1px solid #000;margin-top:3px;padding-top:3px}\n.p80-pay{text-align:center;font-size:10px;margin-top:5px}\n.p80-thanks{text-align:center;font-size:10px;margin-top:5px;font-weight:700}\n\n/* A4 */\n.pA4{font-size:1em;line-height:1.5}\n.a4-top{display:flex;justify-content:space-between;align-items:flex-start;gap:10mm;border-bottom:2px solid #000;padding-bottom:4mm}\n.a4-shop{display:flex;gap:4mm;align-items:flex-start}\n.a4-logo{width:18mm;height:auto;object-fit:contain;display:block;margin:0 auto}\n.a4-name{font-size:1.417em;font-weight:800}\n.a4-sm{font-size:0.917em;color:#333}\n.a4-doc{text-align:right;min-width:58mm}\n.a4-doc-t{font-size:1.333em;font-weight:800;margin-bottom:2mm}\n.a4-doc-r{display:flex;justify-content:space-between;gap:6mm;font-size:0.958em;border-bottom:1px dotted #999;padding:1mm 0}\n.a4-copy{font-size:0.833em;font-weight:800;margin-top:2mm}\n.a4-cust{display:grid;grid-template-columns:1fr 1fr;gap:2mm 6mm;border:1px solid #000;border-radius:2mm;padding:3mm;margin:4mm 0}\n.a4-cust div{display:flex;justify-content:space-between;gap:4mm;font-size:0.958em}\n.a4-cust span{color:#444}\n.a4-table{width:100%;border-collapse:collapse;font-size:0.958em}\n.a4-table th{background:#eee;border:1px solid #000;padding:2mm 1.5mm;font-weight:800;text-align:right}\n.a4-table td{border:1px solid #777;padding:1.6mm 1.5mm;text-align:right}\n.a4-table .c{text-align:center;width:14mm}\n.a4-bottom{display:flex;justify-content:space-between;align-items:flex-start;gap:10mm;margin-top:4mm}\n.a4-note{font-size:0.958em;font-weight:700}\n.a4-tots{min-width:70mm}\n.a4-row{display:flex;justify-content:space-between;gap:6mm;font-size:0.958em;padding:1mm 0;border-bottom:1px dotted #999}\n.a4-grand{display:flex;justify-content:space-between;gap:6mm;font-size:1.167em;font-weight:800;border-top:2px solid #000;border-bottom:2px solid #000;padding:1.5mm 0;margin-top:1mm}\n.a4-sign{display:flex;justify-content:space-between;gap:20mm;margin-top:12mm;font-size:0.917em}\n.a4-sign span{border-top:1px solid #000;padding-top:1.5mm;flex:1;text-align:center}\n\n/* \u0645\u0639\u0627\u064a\u0646\u0629 */\n.pv-tabs{display:flex;gap:8px;padding:12px 16px 0}\n.pv-tab{flex:1;padding:9px;border:1px solid var(--line);background:#fff;border-radius:12px;font:inherit;font-weight:800;font-size:12.5px;color:var(--ink)}\n.pv-tab.on{background:var(--navy);color:#fff;border-color:var(--navy)}\n.pv-note{padding:8px 16px;font-size:11.5px;color:var(--muted);font-weight:700}\n.pv-stage{margin:0 16px;background:#6f6f6f;border-radius:12px;padding:8px;overflow:hidden}\n.pv-sheet{background:#fff;padding:2mm;box-sizing:border-box;transform-origin:top right;margin-inline-start:auto;box-shadow:0 6px 18px rgba(0,0,0,.35)}\n.pv-sheet .paper{margin:0 auto}\n.paper-picks{display:flex;gap:8px}\n.paper-pick{flex:1;padding:9px 6px;border:1px solid var(--line);background:#fff;border-radius:12px;font:inherit;color:var(--ink);display:flex;flex-direction:column;gap:2px;align-items:center}\n.paper-pick b{font-size:13px;font-weight:800}\n.paper-pick i{font-size:10.5px;font-style:normal;color:var(--muted);font-weight:700}\n.paper-pick.on{background:var(--navy);border-color:var(--navy)}\n.paper-pick.on b,.paper-pick.on i{color:#12325E}\n\n/* ================= \u0644\u0648\u062d\u0629 \u0627\u0644\u0645\u062a\u062c\u0631 ================= */\n.dash{padding:12px 14px 26px}\n.dash-acts{display:flex;gap:8px;margin-bottom:12px}\n.dash-acts .btn{flex:1}\n.dash-warn{display:block;width:100%;text-align:center;border:1px solid rgba(196,74,58,.4);background:rgba(196,74,58,.08);color:#8E3327;font:inherit;font-size:12px;font-weight:800;padding:9px;border-radius:12px;margin-bottom:12px}\n.dash-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px}\n.dash-card{display:flex;flex-direction:column;gap:3px;align-items:flex-start;text-align:right;border:1px solid var(--line);background:#fff;border-radius:14px;padding:11px 12px;font:inherit;color:var(--ink);min-height:78px}\n.dc-l{font-size:11px;font-weight:700;color:var(--muted)}\n.dc-v{font-size:17px;font-weight:800;direction:ltr;display:flex;align-items:baseline;gap:3px}\n.dc-v i{font-size:10.5px;font-style:normal;color:var(--muted);font-weight:700}\n.dc-s{font-size:10px;color:var(--muted);font-weight:700}\n.dash-card.good .dc-v{color:#1F7A4C}\n.dash-card.bad .dc-v{color:#C44A3A}\n.dash-card.warn{border-color:rgba(200,162,76,.6);background:#FFF9EC}\n\n/* ===== A4 \u0645\u0637\u0627\u0628\u0642 \u0644\u0641\u0627\u062a\u0648\u0631\u0629 \u0627\u0644\u0646\u0638\u0627\u0645 \u0627\u0644\u0642\u062f\u064a\u0645 ===== */\n.a4-head{display:flex;justify-content:space-between;align-items:flex-start;gap:6mm}\n.a4-shop{text-align:right;flex:1 1 0;min-width:0}\n.pA4 .a4-shop{display:block}\n.a4-name{font-size:1.25em;font-weight:800;color:#1D4FD8}\n.a4-sm{font-size:0.917em;color:#1D4FD8}\n.a4-logo-wrap{flex:0 0 auto;text-align:center}\n.a4-logo{width:18mm;height:auto;object-fit:contain}\n.a4-when{flex:1 1 0;min-width:0;text-align:left;font-size:0.917em;color:#333}\n.a4-type{text-align:center;font-size:1.167em;font-weight:800;margin:3mm 0 2mm}\n.a4-meta{display:flex;justify-content:space-between;align-items:flex-start;gap:6mm;margin:2mm 0 3mm}\n.a4-cust-name{font-size:1.042em;font-weight:700;min-width:55mm}\n.a4-meta-mid{text-align:center;font-size:1em;font-weight:700}\n.a4-meta-num{min-width:45mm;text-align:left;font-size:1.042em;font-weight:700;color:#1D4FD8}\n.a4-words{text-align:center!important;font-weight:800;font-size:0.958em;padding:2mm!important}\n.a4-bal{display:flex;justify-content:flex-end;margin-top:2mm}\n.a4-bal-t{border:1px solid #000;min-width:80mm}\n.a4-bal-t .a4-bal-t-row{display:flex;justify-content:space-between;gap:6mm;font-size:0.958em;padding:1.2mm 2mm;border-bottom:1px solid #bbb}\n.a4-bal-t .a4-bal-t-row:last-child{border-bottom:0}\n.a4-bal-t .a4-bal-t-row.hot{background:#FBE3D2;font-weight:800}\n.a4-return{text-align:center;font-size:0.917em;font-weight:700;margin-top:6mm}\n/* \u0627\u0644\u0631\u0635\u064a\u062f \u0639\u0644\u0649 \u0627\u0644\u0631\u0648\u0644 */\n.p58-bal,.p80-bal{border-top:1px dashed #000;margin-top:4px;padding-top:3px}\n.p58-bal-row,.p80-bal-row{display:flex;justify-content:space-between;font-size:10px;padding:1px 0}\n.p58-bal-row.hot,.p80-bal-row.hot{font-weight:800;background:#eee}\n.p58-type,.p80-words,.p58-return,.p80-return{text-align:center;font-size:10px;font-weight:700;margin-top:3px}\n.p80-words{font-size:10px;margin:3px 0}\n.a4-meta-num{text-align:right!important}\n.a4-cust-name{text-align:left!important}\n.a4-bal-t{min-width:62mm!important;max-width:62mm!important;margin-inline-start:0!important}\n.a4-bal-t .a4-bal-t-row b{min-width:26mm;text-align:left}\n\n.a4-bal-t .a4-bal-t-row span{white-space:nowrap;font-size:0.917em}\n.a4-bal-t{min-width:68mm!important;max-width:68mm!important}\n\n.a4-bal{justify-content:flex-end!important}\n\n.paper.pA4{padding:0 3mm;box-sizing:border-box}\n.a4-bal{justify-content:flex-end!important;padding:0}\n.a4-bal-t{margin:0!important}\n.a4-table{width:100%}\n\n.pA4{font-size:1em}\n.pA4 .a4-name,.pA4 .a4-type,.pA4 .a4-meta-num{color:var(--inv-h,#1D4FD8)}\n.pA4 .a4-grand,.pA4 .a4-bal-t-row.hot,.pA4 .a4-bal-t-row.hot b{color:var(--inv-a,#1D4FD8)}\n.pA4 .a4-bal-t-row.hot{background:rgba(200,162,76,.18)}\n.inv-row{display:flex;gap:6px;flex-wrap:wrap;margin-top:6px}\n.inv-btn{padding:8px 10px;border:1px solid var(--line);background:#fff;border-radius:11px;font:inherit;font-size:12px;font-weight:800;color:var(--ink)}\n.inv-btn.on{background:var(--navy);color:#fff;border-color:var(--navy)}\n.inv-swatch{width:34px;height:34px;border-radius:9px;border:2px solid transparent}\n.inv-swatch.on{border-color:var(--ink)}\n.a4-bal-t{min-width:34em!important;max-width:none!important}\n.a4-bal-t .a4-bal-t-row{gap:3mm}\n.a4-bal-t .a4-bal-t-row b{min-width:8em}\n/* \u0634\u0631\u064a\u0637 \u062a\u0646\u0628\u064a\u0647 \u0628\u0633\u0637\u0631 \u0648\u0627\u062d\u062f \u062a\u062d\u062a \u0627\u0644\u0647\u064a\u062f\u0631 */\n.nb-strip{display:flex;align-items:center;gap:8px;width:calc(100% - 24px);margin:8px 12px 2px;padding:9px 12px;border-radius:12px;border:1px solid rgba(196,74,58,.22);background:#FFF4F1;color:#8E3327;font-family:inherit;font-size:11.5px;font-weight:800;white-space:nowrap;overflow:hidden;text-align:right;cursor:pointer}\n.nb-strip b{font-size:12px;font-weight:800;flex:0 1 auto;overflow:hidden;text-overflow:ellipsis}\n.nb-strip i{font-style:normal;font-weight:700;color:#A9603F;flex:0 0 auto}\n.nb-strip svg{width:14px;height:14px;flex:0 0 auto;opacity:.7;transform:rotate(180deg)}\n.nb-dot{width:7px;height:7px;border-radius:50%;background:#C44A3A;flex:0 0 auto}\n/* \u0634\u0631\u064a\u0637 \u0627\u0644\u0625\u062c\u0645\u0627\u0644\u064a: \u0627\u0644\u0625\u062c\u0645\u0627\u0644\u064a \u0623\u0643\u0628\u0631 \u0631\u0642\u0645 \u0648\u062b\u0627\u0628\u062a \u0641\u064a \u0645\u0643\u0627\u0646\u0647\u060c \u0648\u0627\u0644\u0623\u0632\u0631\u0627\u0631 \u0641\u064a \u0639\u0645\u0648\u062f \u0644\u0648\u062d\u062f\u0647\u0645 */\n.sale-totalbar{display:grid!important;grid-template-columns:minmax(0,1fr) auto;align-items:center;column-gap:8px;white-space:nowrap}\n.sale-totalbar .stb-figs{display:flex!important;flex-direction:row;flex-wrap:wrap;align-items:baseline;gap:2px 8px;min-width:0}\n.sale-totalbar .stb-row{flex-wrap:nowrap}\n.sale-totalbar .stb-box{font-size:26px!important;line-height:1.05;font-weight:800;padding:4px 8px!important;min-width:0!important}\n.sale-totalbar .stb-box.small{font-size:14px!important;padding:3px 6px!important}\n.sale-totalbar .stb-label{font-size:11px!important}\n.sale-totalbar .stb-label2{font-size:10px!important}\n.sale-totalbar .stb-acts{display:flex!important;align-items:center;gap:6px;flex:0 0 auto}\n.sale-totalbar .stb-go,.sale-totalbar .stb-disc{flex:0 0 auto;white-space:nowrap}\n.seg{max-width:100%;scroll-padding-inline:12px;padding-inline-end:16px}\n/* \u0635\u0641 \u0627\u0644\u0641\u0644\u0627\u062a\u0631: \u0628\u064a\u062a\u0632\u062d \u062f\u0627\u062e\u0644 \u0646\u0641\u0633\u0647 \u0645\u0639 \u062a\u0644\u0627\u0634\u064a \u0639\u0644\u0649 \u0627\u0644\u062d\u0631\u0641 \u0639\u0634\u0627\u0646 \u064a\u0628\u0627\u0646 \u0625\u0646 \u0641\u064a\u0647 \u0643\u0645\u0627\u0646 */\n.seg{-webkit-mask-image:linear-gradient(to left,transparent 0,#000 16px);mask-image:linear-gradient(to left,transparent 0,#000 16px);padding-inline:12px 16px}\n/* \u0623\u064a \u0623\u064a\u0642\u0648\u0646\u0629 \u062c\u0648\u0647 \u0632\u0631\u0627\u0631 \u0628\u062d\u062c\u0645 \u062b\u0627\u0628\u062a \u2014 \u0645\u0646 \u063a\u064a\u0631 \u0643\u062f\u0647 \u0627\u0644\u0640SVG \u0628\u064a\u0627\u062e\u062f \u0639\u0631\u0636 \u0627\u0644\u0632\u0631\u0627\u0631 \u0643\u0644\u0647 */\n.btn svg,.mini svg,.stb-go svg,.stb-disc svg,.opt svg{width:18px;height:18px;flex:0 0 auto;vertical-align:-3px}\n.btn-block svg{width:18px;height:18px}\n/* ---------- \u0625\u0644\u063a\u0627\u0621 \u0627\u0644\u0641\u0627\u062a\u0648\u0631\u0629 \u0627\u0644\u0644\u064a \u0639\u0644\u064a\u0647\u0627 \u0645\u0631\u062a\u062c\u0639 ---------- */\n.sheet .opt.muted{background:#F2F6FD;color:#98A2B3}\n.vnotice{background:#FFF4F1;border:1px solid rgba(196,74,58,.25);border-radius:12px;padding:10px 12px;margin:0 0 10px}\n.vnotice b{display:block;font-size:12.5px;font-weight:800;color:#8E3327;margin-bottom:2px;line-height:1.5}\n.vnotice span{display:block;font-size:11px;color:#8E3327;opacity:.9;line-height:1.55;font-weight:600}\n.vlist{margin:0 0 14px;display:flex;flex-direction:column;gap:8px}\n.vrow{display:flex;align-items:center;gap:10px;background:#fff;border:1px solid var(--line);border-radius:12px;padding:9px 10px}\n.vrow .vinfo{flex:1;min-width:0;text-align:right}\n.vrow .vinfo b{display:block;font-size:12.5px;font-weight:800;color:var(--ink);direction:ltr;text-align:right}\n.vrow .vinfo span{display:block;font-size:10.5px;color:var(--muted);font-weight:600}\n.vbtn{flex:0 0 auto;display:flex;align-items:center;gap:6px;background:#FBEDEA;border:1px solid rgba(196,74,58,.25);color:#8E3327;border-radius:10px;padding:8px 11px;font-size:12px;font-weight:800;white-space:nowrap}\n.vbtn svg{width:15px;height:15px;color:#8E3327}\n\n/* ---------- \u0634\u0628\u0643\u0629 \u0627\u0644\u0625\u062c\u0631\u0627\u0621\u0627\u062a \u0627\u0644\u0633\u0631\u064a\u0639\u0629 + \u0634\u0628\u0643\u0629 \u0627\u0644\u062a\u0642\u0627\u0631\u064a\u0631 ---------- */\n.qa{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin:0 0 10px;direction:rtl}\n.qa-t{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:7px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 6px;min-height:84px;font-size:11px;font-weight:800;color:var(--ink);line-height:1.25;text-align:center}\n.qa-t svg{width:24px;height:24px;color:var(--gold-deep)}\n.qa-main{grid-column:1 / span 2;flex-direction:row;gap:9px;background:var(--navy);border-color:var(--navy);color:#F6EFDF;font-size:13px}\n.qa-main svg{color:var(--gold-light);width:26px;height:26px}\n.rg{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;direction:rtl}\n.rg-t{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:7px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 6px;min-height:88px;font-size:11px;font-weight:800;color:var(--ink);line-height:1.25;text-align:center}\n.rg-t svg{width:24px;height:24px;color:var(--navy)}\n\n/* ===== \u0627\u0644\u062a\u062f\u0642\u064a\u0642 ===== */\n.au-ok{display:flex;flex-direction:column;align-items:center;gap:8px;margin:14px 12px;padding:22px 16px;border-radius:18px;background:#EAF6EE;border:1px solid #BFE3C9;text-align:center}\n.au-ok .au-badge{display:grid;place-items:center;width:46px;height:46px;border-radius:50%;background:#1F7A45;color:#fff}\n.au-ok .au-badge svg{width:26px;height:26px}\n.au-ok b{font-size:19px;color:#14532D}\n.au-ok span{font-size:12px;color:#3F6B51;font-weight:700;line-height:1.6}\n.au-bad{margin:14px 12px;padding:16px;border-radius:18px;background:#FDECEA;border:1px solid #F3C7C0}\n.au-bad b{display:block;font-size:19px;color:#8E2F22}\n.au-bad span{display:block;font-size:12px;color:#8A5A52;font-weight:700;margin-top:4px;line-height:1.6}\n.au-list{display:grid;gap:8px;padding:0 12px}\n.au-row{display:grid;gap:4px;text-align:right;background:#fff;border:1px solid var(--line,#DCE7FB);border-radius:14px;padding:12px 13px;font:inherit;color:var(--navy);box-shadow:0 1px 2px #1424390d}\n.au-doc{font-size:12px;font-weight:800;color:var(--muted,#7C8BA3)}\n.au-doc b{color:var(--navy);font-size:13px}\n.au-line{font-size:14.5px;font-weight:900;line-height:1.35}\n.au-what{font-size:12px;font-weight:700;color:var(--muted,#7C8BA3)}\n.au-nums{display:flex;gap:6px;flex-wrap:wrap;margin-top:5px}\n.au-nums i{font-style:normal;font-size:11.5px;font-weight:800;background:#F6F1E6;border-radius:8px;padding:4px 7px;color:#5C4A22}\n.au-nums i.au-diff{background:#FDECEA;color:#8E2F22}\n.au-nums b{font-weight:900}\n.au-checks{margin:16px 12px 26px;border-top:1px solid var(--line,#DCE7FB);padding-top:12px}\n.au-ch-h{font-size:12px;font-weight:800;color:var(--muted,#7C8BA3);margin-bottom:8px}\n.au-ch{display:flex;justify-content:space-between;gap:10px;padding:7px 0;border-bottom:1px dashed rgba(0,0,0,.08);font-size:12.5px;font-weight:700}\n.au-ch span{color:#4B5563}\n.au-ch b{color:var(--navy);white-space:nowrap}\n\n/* ===== \u062a\u0628\u0648\u064a\u0628 \u0627\u0644\u062a\u062f\u0642\u064a\u0642/\u0627\u0644\u0635\u064a\u0627\u0646\u0629 ===== */\n.au-tabs{display:flex;direction:rtl;gap:6px;margin:12px 12px 0;padding:4px;background:#F1ECE2;border-radius:14px}\n.au-tab{flex:1;border:0;background:transparent;font:inherit;font-size:13.5px;font-weight:900;color:#7A6A4F;padding:10px 6px;border-radius:11px}\n.au-tab.on{background:#fff;color:var(--navy,#12325E);box-shadow:0 1px 3px #1424391a}\n.au-fixb{margin-top:9px;width:100%;justify-content:center;font-size:13.5px;padding:11px 12px;border-radius:12px}\n.au-why{margin-top:9px;display:block;font-size:12px;font-weight:800;color:#8E2F22;background:#FDECEA;border-radius:10px;padding:8px 10px}\n.au-allwrap{margin:16px 12px 26px}\n.au-hint{margin-top:8px;font-size:11.5px;font-weight:700;color:var(--muted,#7C8BA3);text-align:center;line-height:1.6}\n.fx h3{margin:0 0 10px;font-size:17px;font-weight:900;color:var(--navy,#12325E)}\n.fx-list{margin:0 0 12px;padding:0;list-style:none;display:grid;gap:8px;max-height:46vh;overflow:auto}\n.fx-list li{background:#FBF7EE;border:1px solid #DCE7FB;border-radius:12px;padding:10px 12px}\n.fx-list li b{display:block;font-size:13.5px;font-weight:900;color:var(--navy,#12325E)}\n.fx-list li span{display:block;font-size:12px;font-weight:700;color:#6B7280;margin-top:2px}\n.fx-note{margin:0 0 12px;font-size:12px;font-weight:700;color:#6B5A3A;background:#FFF6E5;border-radius:12px;padding:10px 12px;line-height:1.6}\n.au-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:7px;flex-wrap:wrap}\n.au-foot .au-nums{margin-top:0}\n.au-foot .au-fixb{width:auto;margin:0;padding:9px 12px;font-size:12.5px;border-radius:11px;flex:0 0 auto}\n.au-foot .au-why{margin:0;flex:1 1 100%}\n\n/* ---------- \u0633\u062a\u0627\u064a\u0644 \u0642\u064a\u0648\u062f: \u062e\u0644\u0641\u064a\u0629 \u0641\u0627\u062a\u062d\u0629 \u0648\u0645\u0631\u0628\u0639\u0627\u062a \u0664 \u0641\u064a \u0627\u0644\u0633\u0637\u0631 ---------- */\n.qsum{margin:10px 14px 2px;padding:10px 12px;background:#fff;border:1px solid #E5EBF7;border-radius:10px;\n  font-size:12px;font-weight:700;color:#5D6F8C;line-height:1.7}\n.qsum b{color:#1F3A5F;font-weight:800}\n.qsect{padding:14px 16px 6px;font-size:12px;font-weight:800;color:#12325E}\n.qgrid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;padding:0 12px}\n.qtile{display:flex;flex-direction:column;align-items:center;justify-content:flex-start;gap:7px;\n  background:#fff;border:1px solid #E5EBF7;border-radius:10px;padding:12px 4px 10px;font-family:inherit;\n  color:#12325E;min-height:78px}\n.qtile:active{background:#F3F7FC}\n.qtile svg{width:26px;height:26px;flex:0 0 auto;stroke:#12325E}\n.qtile span{font-size:10.5px;font-weight:700;color:#5D6F8C;line-height:1.25;text-align:center}\n.qnote{margin:14px 16px 24px;font-size:11px;font-weight:700;color:#98A2B3}\n.qnote button{background:none;border:0;font-family:inherit;font-size:11px;font-weight:800;color:#4A6FA5;text-decoration:underline;padding:0}\n/* \u062a\u0642\u0627\u0631\u064a\u0631: \u0646\u0641\u0633 \u0627\u0644\u0645\u0631\u0628\u0639\u0627\u062a */\n.rg{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}\n.rg-t{display:flex;flex-direction:column;align-items:center;gap:7px;background:#fff;border:1px solid #E5EBF7;\n  border-radius:10px;padding:12px 4px 10px;font-family:inherit;color:#12325E;min-height:78px}\n.rg-t svg{width:26px;height:26px;flex:0 0 auto;stroke:#12325E}\n.rg-t span{font-size:10.5px;font-weight:700;color:#5D6F8C;line-height:1.25;text-align:center}\n/* \u0627\u0644\u0634\u0631\u064a\u0637 \u0627\u0644\u0633\u0641\u0644\u064a: \u0623\u0628\u064a\u0636 \u0647\u0627\u062f\u064a \u0628\u062e\u0637 \u0641\u0627\u0635\u0644 \u0631\u0641\u064a\u0639 */\n.tabbar{background:#fff!important;border-top:1px solid #E5EBF7;box-shadow:none!important}\n.tabbar button{color:#8A97A6!important;font-weight:700!important}\n.tabbar button.on{color:#1F3A5F!important}\n.tabbar button.on::before{background:#4A6FA5!important;height:2px!important}\n\n/* \u0647\u064a\u062f\u0631 \u0628\u0627\u0646\u0631 \u0627\u0644\u0634\u0639\u0627\u0631: \u062e\u0644\u0641\u064a\u0629 \u0641\u0627\u062a\u062d\u0629\u060c \u0627\u0644\u0634\u0639\u0627\u0631 \u0628\u0646\u0633\u0628\u0647 \u0627\u0644\u0623\u0635\u0644\u064a\u0629 (\u0628\u062f\u0648\u0646 \u0642\u0635 \u0623\u0648 \u062a\u0645\u062f\u064a\u062f) */\n.qbrand{display:grid;grid-template-columns:40px minmax(0,1fr) 40px;align-items:center;gap:4px;\n  background:#fff;padding:8px 10px 10px}\n.qbrand-logo{display:block;width:auto;height:92px;justify-self:center}\n.qbrand-btn{background:none;border:0;padding:6px;color:#12325E;display:grid;place-items:center;font-family:inherit}\n.qbrand-btn svg{width:22px;height:22px;stroke:#12325E}\n.qrule{height:2px;background:linear-gradient(90deg,#1D4FD8,#2A63E8,#1D4FD8);opacity:.6}\n\n/* \u0647\u064a\u062f\u0631 \u0641\u0627\u062a\u062d \u0644\u0644\u0641\u0627\u062a\u0648\u0631\u0629 */\n.admin-hdr.light{background:#fff!important;color:#12325E!important;border-bottom:1px solid #E8EFFC}\n.admin-hdr.light h1{color:#12325E}\n.admin-hdr.light .sub{color:#7C8899}\n.admin-hdr.light .mini{background:#F2F6FD;color:#12325E}\n.admin-hdr.light .helpbtn{background:#F2F6FD;color:#12325E;border-color:#E5EBF7}\n/* \u0645\u0631\u0628\u0639\u0627\u062a \u0625\u062c\u0631\u0627\u0621\u0627\u062a \u0627\u0644\u0641\u0627\u062a\u0648\u0631\u0629 */\n.qt-primary{border-color:#DCE7FB!important;background:#FFFFFF}\n.qt-primary svg{stroke:#1D4FD8!important}\n.qt-danger svg{stroke:#B03A2E!important}\n.qt-danger span{color:#8E3327}\n\n/* ---------- \u0634\u0627\u0634\u0629 \u0627\u0644\u0628\u064a\u0639 \u0639\u0644\u0649 \u0627\u0644\u0633\u062a\u0627\u064a\u0644 \u0627\u0644\u0641\u0627\u062a\u062d (\u0632\u064a \u0634\u0627\u0634\u0629 \u0627\u0644\u0641\u0627\u062a\u0648\u0631\u0629) ---------- */\n.sale-hdr{background:#fff!important;color:#12325E!important;border-bottom:1px solid #E8EFFC;box-shadow:none}\n.sale-hdr b{color:#12325E;font-weight:800}\n.sale-hdr .mini{background:#F2F6FD!important;color:#12325E!important;border:1px solid #E5EBF7}\n.sale-hdr .mini svg{stroke:#12325E}\n.sale-totalbar{background:#fff!important;color:#12325E!important;border-top:1px solid #E8EFFC;box-shadow:0 -2px 10px rgba(18,41,74,.05)}\n.stb-label,.stb-label2,.stb-cur{color:#5D6F8C}\n.stb-box{background:#F4F8FE!important;color:#12325E!important;border:1px solid #E5EBF7}\n.stb-box.small{background:#F4F8FE!important}\n.stb-go{background:linear-gradient(135deg,#DCE7FB,#2A63E8)!important;color:#0F3AA8!important;border:1px solid #DCE7FB!important;box-shadow:none}\n.stb-go svg{stroke:#0F3AA8}\n.stb-disc{background:#fff!important;color:#12325E!important;border:1px solid #E5EBF7!important;font-weight:800}\n.stb-disc.on{background:rgba(200,162,76,.16)!important;color:#7A5300!important;border-color:#DCE7FB!important}\n.stb-dline{color:#5D6F8C}\n.stb-dline b{color:#1D4FD8}\n.sale-table{border:1px solid #E5EBF7!important;background:#fff}\n.sale-thead{background:#F4F8FE!important;color:#5D6F8C!important;font-weight:800!important;border-bottom:1px solid #E8EFFC}\n.sale-tr{border-top:1px solid #EEF1F6!important}\n.sale-tr:nth-child(even){background:#FBFCFE}\n.st-open{color:#12325E!important;font-weight:800}\n.st-in{border:1px solid #E5EBF7!important;background:#fff!important;color:#12325E!important}\n.st-in:focus{border-color:#DCE7FB!important;box-shadow:0 0 0 2px rgba(217,190,122,.18)}\n.st-tot{color:#12325E!important}\n.st-ic{background:#F4F8FE!important;color:#12325E!important}\n.st-ic svg{stroke:#12325E}\n.st-ic.danger{background:#FDF1EF!important;color:#B03A2E!important}\n.st-ic.danger svg{stroke:#B03A2E}\n.sale-tools .tool{background:#fff;color:#12325E;border:1px solid #E5EBF7;border-radius:12px}\n.sale-tools .tool svg{stroke:#12325E}\n.tool-q{border:1px solid #E5EBF7;background:#fff;color:#12325E}\n.tool-q:focus{border-color:#DCE7FB;box-shadow:0 0 0 2px rgba(217,190,122,.16)}\n.sale-foot-tools .btn-ghost{background:#fff;border:1px solid #E5EBF7;color:#12325E}\n.sale-foot-tools .btn-gold{background:linear-gradient(135deg,#DCE7FB,#2A63E8);color:#0F3AA8;border:1px solid #DCE7FB}\n.sale-res .resrow{background:#fff;border:1px solid #E8EFFC;border-radius:12px}\n.sale-res .resrow .rname{color:#12325E}\n.toast{background:#fff!important;color:#12325E!important;border:1px solid #E5EBF7;box-shadow:0 8px 24px rgba(18,41,74,.12)}\n\n/* ---------- \u0634\u0627\u0634\u0629 \u0627\u0644\u0628\u064a\u0639: \u0627\u0644\u0639\u0645\u064a\u0644 \u0648\u0637\u0631\u064a\u0642\u0629 \u0627\u0644\u062f\u0641\u0639 \u0648\u0627\u0644\u0625\u062c\u0631\u0627\u0621\u0627\u062a ---------- */\n.sale-cust .sc-head{font-size:12px;font-weight:800;color:#12325E;margin:2px 0 4px}\n.sale-cust{background:#fff;border:1px solid #E5EBF7;border-radius:12px;padding:10px}\n.sale-cust .sc-row input{background:#fff;border:1px solid #E5EBF7;color:#12325E}\n.sale-cust .sc-btns .btn{background:#F4F8FE;border:1px solid #E5EBF7;color:#12325E;font-weight:800}\n.sc-pay{display:grid;grid-template-columns:1fr 1fr;gap:8px}\n.pay-pick{display:flex;align-items:center;justify-content:center;gap:6px;padding:12px 8px;border-radius:12px;border:1px solid #E5EBF7;background:#fff;color:#12325E;font-family:inherit;font-size:12.5px;font-weight:800}\n.pay-pick svg{width:18px;height:18px;stroke:#12325E}\n.pay-pick.on{border:2px solid #DCE7FB;background:#FFFFFF;color:#12325E}\n.pay-pick.on svg{stroke:#1D4FD8}\n.pay-more{grid-column:1 / -1;background:none;border:0;font-family:inherit;font-size:11.5px;font-weight:800;color:#4A6FA5;text-decoration:underline;padding:4px}\n.sale-acts{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;padding:10px 12px 0}\n.act-t{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;min-height:66px;background:#fff;border:1px solid #E5EBF7;border-radius:12px;font-family:inherit;color:#12325E;font-size:11.5px;font-weight:800;padding:8px 4px}\n.act-t svg{width:22px;height:22px;stroke:#12325E}\n.act-t.danger{border-color:#F0D3CE;background:#FDF6F5}\n.act-t.danger svg{stroke:#B03A2E}\n.act-t.danger span{color:#8E3327}\n.tool-lab{flex-direction:column;gap:2px;width:auto!important;min-width:52px;padding:5px 6px!important;height:auto!important}\n.tool-lab i{font-style:normal;font-size:9.5px;font-weight:800;color:#5D6F8C;line-height:1}\n.sale-foot-tools{padding-bottom:calc(var(--barh,61px) + 16px)}\n/* \u0631\u0633\u0627\u0626\u0644 \u0627\u0644\u0634\u0627\u0634\u0629 \u0628\u062a\u0638\u0647\u0631 \u0641\u0648\u0642 \u0645\u0634 \u0641\u0648\u0642 \u0627\u0644\u0623\u0632\u0631\u0627\u0631 */\n.on-sale .toast{top:calc(env(safe-area-inset-top,0px) + 10px)!important;bottom:auto!important;inset-inline:16px}\n.sale-cust{padding:8px 10px}\n.sale-cust .sc-row{gap:6px}\n.sale-cust .sc-btns .btn{padding:8px 10px;font-size:12px}\n.pay-pick{padding:10px 6px}\n.sc-pay{gap:6px}\n/* ---------- \u0645\u0633\u0627\u062d\u0629 \u062a\u062d\u062a \u0643\u0641\u0627\u064a\u0629 + \u0636\u063a\u0637 \u0627\u0644\u0645\u0633\u0627\u0641\u0627\u062a \u0639\u0644\u0649 \u0627\u0644\u0634\u0627\u0634\u0627\u062a \u0627\u0644\u0636\u064a\u0642\u0629 ---------- */\n.on-sale #root{padding-bottom:calc(var(--nav-h) + var(--barh,61px) + 34px + env(safe-area-inset-bottom,0px))!important}\n.on-sale .sale-acts{padding-bottom:6px}\n@media (max-height:740px){\n  .sale-hdr{padding:7px 10px}\n  .sale-meta{padding:6px 10px 0}\n  .sale-meta .sm-field span{font-size:10.5px}\n  .sale-meta input,.sale-meta .date-field{height:40px!important;font-size:13px!important}\n  .sale-tools{padding:6px 10px}\n  .sale-tools .tool{width:38px;height:38px}\n  .tool-q{padding:8px}\n  .sale-table{margin:0 8px}\n  .sale-thead{padding:5px 6px;font-size:10.5px}\n  .sale-cust{padding:6px 8px;gap:6px}\n  .sale-cust .sc-row input{height:38px}\n  .sale-cust .sc-btns .btn{padding:6px 8px;font-size:11.5px}\n  .sc-head{margin:0 0 2px!important;font-size:11.5px!important}\n  .pay-pick{padding:8px 4px;font-size:11.5px;gap:4px}\n  .pay-pick svg{width:16px;height:16px}\n  .pay-more{font-size:11px;padding:2px}\n  .sale-acts{padding:8px 8px 0;gap:6px}\n  .act-t{min-height:56px;font-size:11px;gap:4px;padding:6px 3px}\n  .act-t svg{width:19px;height:19px}\n  .holds-strip{padding:4px 10px}\n}\n@media (max-height:660px){\n  .sale-acts{grid-template-columns:repeat(3,1fr)}\n  .act-t{min-height:52px}\n}\n.sale-cust .sc-btns.one{grid-template-columns:1fr}\n.sale-cust .sc-btns.one .btn{width:100%}\n\n/* ================= \u062a\u0648\u062d\u064a\u062f \u0627\u0644\u0634\u0643\u0644: \u0643\u0644 \u0627\u0644\u0634\u0627\u0634\u0627\u062a \u0639\u0644\u0649 \u0633\u062a\u0627\u064a\u0644 \u0634\u0627\u0634\u0629 \u0627\u0644\u0628\u064a\u0639 ================= */\n/* \u0627\u0644\u0647\u064a\u062f\u0631 \u0627\u0644\u0625\u062f\u0627\u0631\u064a \u0641\u064a \u0643\u0644 \u0627\u0644\u0634\u0627\u0634\u0627\u062a: \u0623\u0628\u064a\u0636 \u0648\u0646\u0635 \u0643\u062d\u0644\u064a */\n.admin-hdr{background:#fff!important;color:#12325E!important;border-bottom:1px solid #E8EFFC;border-radius:0!important;box-shadow:none!important}\n.admin-hdr h1{color:#12325E!important;font-weight:800}\n.admin-hdr .sub{color:#7C8899!important}\n.admin-hdr .mini{background:#F2F6FD!important;color:#12325E!important;border:1px solid #E5EBF7!important}\n.admin-hdr .mini svg{stroke:#12325E!important}\n.admin-hdr .helpbtn{background:#F2F6FD!important;color:#12325E!important;border:1px solid #E5EBF7!important}\n.admin-hdr .helpbtn svg{stroke:#12325E!important}\n/* \u0627\u0644\u0643\u0631\u0648\u062a \u0648\u0627\u0644\u062d\u0642\u0648\u0644 \u0648\u0627\u0644\u0623\u0632\u0631\u0627\u0631 */\n.card,.row-item,.stat{background:#fff!important;border:1px solid #E5EBF7!important;box-shadow:0 1px 2px rgba(18,41,74,.04)!important;border-radius:14px!important}\n.stat.gold,.stat.navy{background:#fff!important;border:1px solid #E5EBF7!important}\n.stat.gold span,.stat.navy span{color:#7C8899!important}\n.stat.gold b{color:#1D4FD8!important}\n.stat.navy b{color:#12325E!important}\n.field input,.field select,.field textarea{border:1px solid #E5EBF7!important;border-radius:12px!important;background:#fff!important;color:#12325E!important}\n.field input:focus,.field select:focus,.field textarea:focus{border-color:#DCE7FB!important;box-shadow:0 0 0 2px rgba(217,190,122,.18)!important}\n.btn-gold{background:linear-gradient(135deg,#DCE7FB,#2A63E8)!important;color:#0F3AA8!important;border:1px solid #DCE7FB!important;box-shadow:none!important}\n.btn-primary{background:#F2F6FD!important;color:#12325E!important;border:1px solid #E5EBF7!important}\n.btn-ghost{background:#fff!important;border:1px solid #E5EBF7!important;color:#12325E!important}\n.btn-danger{background:#FDF1EF!important;color:#B03A2E!important;border:1px solid #F0D3CE!important}\n/* \u0627\u0644\u0634\u0631\u0627\u0626\u062d \u0648\u0627\u0644\u062a\u0628\u0648\u064a\u0628\u0627\u062a \u0627\u0644\u0645\u062e\u062a\u0627\u0631\u0629 */\n.seg button.on,.cal-day.on,.pv-tab.on,.paper-pick.on,.inv-btn.on{background:#FFFFFF!important;color:#12325E!important;border-color:#DCE7FB!important}\n/* \u0634\u0631\u064a\u0637 \u0627\u0644\u0625\u062c\u0645\u0627\u0644\u064a \u0627\u0644\u0642\u062f\u064a\u0645 (\u0634\u0627\u0634\u0629 \u0627\u0644\u062f\u0641\u0639) */\n.totals{background:#fff!important;color:#12325E!important;border:1px solid #E5EBF7!important;box-shadow:none!important}\n.totals b,.totals span,.totals .r span{color:#12325E!important}\n.totals .gold,.totals .tot{color:#1D4FD8!important}\n/* \u0631\u0633\u0627\u0626\u0644 */\n.toast{background:#fff!important;color:#12325E!important;border:1px solid #E5EBF7!important;box-shadow:0 8px 24px rgba(18,41,74,.12)!important}\n/* \u0627\u0644\u062f\u0631\u062c \u0627\u0644\u062c\u0627\u0646\u0628\u064a */\n.drawer{background:#fff!important;box-shadow:-14px 0 34px rgba(18,41,74,.12)!important}\n/* \u0623\u064a \u0647\u064a\u062f\u0631 \u0643\u062d\u0644\u064a \u0642\u062f\u064a\u0645 \u0641\u0627\u0636\u0644 */\n.pos-home-bar{background:#fff!important;color:#12325E!important;box-shadow:none!important;border-bottom:1px solid #E8EFFC}\n.pos-home-bar .pos-bar-button{background:#F2F6FD!important;color:#12325E!important}\n.qa-main{background:#fff!important;border-color:#E5EBF7!important;color:#12325E!important}\n.sd-zoom-label{background:#fff!important;color:#12325E!important;border:1px solid #E5EBF7}\n/* \u0639\u0646\u0627\u0648\u064a\u0646 \u0627\u0644\u0623\u0642\u0633\u0627\u0645 */\n.sect-head h2{color:#12325E!important}\n.sect-head h2 i{background:#1D4FD8!important}\n/* \u062d\u0642\u0648\u0644 \u0627\u0644\u0628\u062d\u062b \u0648\u0627\u0644\u062a\u0628\u0648\u064a\u0628\u0627\u062a \u0627\u0644\u0641\u0627\u062a\u062d\u0629 */\n.tabbar{background:#fff!important;border-top:1px solid #E5EBF7!important;box-shadow:none!important}\n.tabbar button{color:#8A97A6!important}\n.tabbar button.on{color:#12325E!important}\n.tabbar button.on::before{background:#1D4FD8!important}\n/* \u062a\u0646\u0628\u064a\u0647 \u0627\u0644\u0646\u0633\u062e\u0629 \u0627\u0644\u0627\u062d\u062a\u064a\u0627\u0637\u064a\u0629 \u0628\u0642\u0649 \u0633\u0637\u0631 \u0647\u0627\u062f\u064a \u0641\u064a \u0627\u0644\u0634\u0627\u0634\u0629 \u0627\u0644\u0623\u0648\u0644\u0649 \u0628\u0633 */\n.nb-strip{display:none!important}\n.mg-h{color:#12325E!important}\n\n/* ---- \u0645\u0631\u0628\u0639 \u0627\u062e\u062a\u064a\u0627\u0631 \u0648\u0627\u0636\u062d (\u0643\u0627\u0646 \u0628\u064a\u062a\u0631\u0633\u0645 \u0643\u062e\u0627\u0646\u0629 \u0641\u0627\u0636\u064a\u0629 \u0628\u0639\u0631\u0636 \u0627\u0644\u0634\u0627\u0634\u0629) ---- */\n.field label.chk-row{display:flex;align-items:center;gap:10px;font-size:13px;font-weight:800;color:var(--navy);margin-bottom:0;cursor:pointer}\n.field label.chk-row>span{flex:1;line-height:1.5}\n.field label.chk-row input[type=checkbox]{appearance:none;-webkit-appearance:none;width:22px!important;height:22px!important;min-width:22px;flex:0 0 auto;margin:0!important;padding:0!important;border:1.6px solid rgba(11,32,56,.38)!important;border-radius:6px!important;background:#fff!important;position:relative;box-shadow:none!important}\n.field label.chk-row input[type=checkbox]:focus{box-shadow:0 0 0 3px rgba(200,162,76,.20)!important;border-color:var(--gold)!important}\n.field label.chk-row input[type=checkbox]:checked{background:var(--navy)!important;border-color:var(--navy)!important}\n.field label.chk-row input[type=checkbox]:checked::after{content:'';position:absolute;left:5px;top:5px;width:11px;height:6px;border-left:2.2px solid #fff;border-bottom:2.2px solid #fff;transform:rotate(-45deg)}\n\n/* ---- \u0627\u062e\u062a\u064a\u0627\u0631 \u0635\u0646\u0641 \u0644\u0644\u0641\u0627\u062a\u0648\u0631\u0629: \u0635\u0641\u0648\u0641 \u0627\u0644\u0643\u0634\u0641 (\u0627\u0633\u0645 / \u0645\u062a\u0627\u062d / \u0633\u0639\u0631) \u0628\u0646\u0641\u0633 \u0623\u0644\u0648\u0627\u0646 \u0627\u0644\u062a\u0637\u0628\u064a\u0642 ---- */\n.pk-count{font-size:11px;font-weight:800;color:var(--muted);margin:0 2px 8px}\n.sheet .opt.pk-row{display:flex;align-items:center;gap:10px;text-align:right;padding:9px 10px;margin-bottom:6px}\n.pk-row .rthumb{width:34px;height:34px;border-radius:9px;overflow:hidden;flex:0 0 auto;display:flex;align-items:center;justify-content:center;background:#F2F6FD;color:var(--muted)}\n.pk-row .rthumb img{width:100%;height:100%;object-fit:cover}\n.pk-main{flex:1;min-width:0;display:block}\n.pk-main b{display:block;font-size:13px;font-weight:800;color:var(--navy);line-height:1.35;overflow-wrap:anywhere}\n.pk-main i{display:block;font-size:10.5px;font-weight:700;color:var(--muted);font-style:normal;margin-top:2px}\n.pk-price{flex:0 0 auto;font-size:13px;font-weight:800;color:var(--navy);display:flex;align-items:baseline;gap:3px}\n.pk-price u{font-size:10px;font-weight:700;color:var(--muted);text-decoration:none}\n.sheet .opt.pk-row.out{background:#F2F6FD}\n.sheet .opt.pk-row.out .pk-main b,.sheet .opt.pk-row.out .pk-price{color:#5C6573}\n.pk-foot{border-top:1px solid var(--line);padding-top:10px;margin-top:4px}\n.pk-foot .btn{margin:0}\n/* ===== Soft Dreams blue theme (sample, not shipped) ===== */\n:root{\n  --navy:#12325E;--navy-2:#1D4FD8;--gold:#1D4FD8;--gold-deep:#0F3AA8;--gold-light:#DCE7FB;\n  --cream:#F2F6FD;--cream-2:#E8EFFC;--card:#FFFFFF;--ink:#12325E;--muted:#7C8BA3;\n  --line:#E5EBF7;--shadow:0 8px 24px rgba(20,50,120,.08);--radius:20px;\n  --blue:#1D4FD8;--blue-deep:#0F3AA8;--green:#0E8A5F;--amber:#B4741A;--red:#C0392B;\n}\nbody{background:#F2F6FD;color:var(--navy);font-variant-numeric:tabular-nums}\n#root{background:#F2F6FD}\n.topbar{background:#fff;border-bottom:1px solid var(--line);box-shadow:0 2px 10px rgba(20,50,120,.04)}\n.topbar img{width:42px;height:42px;border-radius:12px;object-fit:contain;background:#fff;padding:2px;border:1px solid var(--line)}\n.topbar b{color:var(--navy)}\n.topbar span{color:var(--muted)}\n.admin-hdr{background:linear-gradient(150deg,#1B4BC8,#0F2E7A);color:#fff;border-radius:0 0 26px 26px}\n.admin-hdr .sub{color:rgba(255,255,255,.75)}\n.sect-head h2{color:var(--navy);font-weight:800}\n.sect-head h2 i{background:linear-gradient(180deg,#2A63E8,#123FA6)}\n.sect-head .mini{color:var(--blue);font-weight:800}\n.card{background:#fff;border:1px solid #EDF2FB;border-radius:20px;box-shadow:0 6px 18px rgba(20,50,120,.06)}\n.stat{border:1px solid #EDF2FB;border-radius:18px;box-shadow:0 6px 18px rgba(20,50,120,.05)}\n.stat b{color:var(--navy)}\n.stat span{color:var(--muted)}\n.stat.gold{background:linear-gradient(150deg,#E9F0FE,#DCE7FB);border-color:#DCE7FB}\n.stat.gold b,.stat.gold span{color:var(--blue-deep)}\n.stat.navy{background:linear-gradient(150deg,#2A63E8,#123FA6);border-color:transparent}\n.stat.navy b{color:#fff}.stat.navy span{color:rgba(255,255,255,.78)}\n.btn{border-radius:15px;font-weight:800}\n.btn-primary{background:linear-gradient(150deg,#2A63E8,#123FA6);color:#fff;box-shadow:0 10px 22px rgba(29,79,216,.25)}\n.btn-gold{background:#E9F0FE;color:var(--blue-deep);border:1px solid #DCE7FB}\n.btn-ghost{background:#fff;border:1px solid var(--line);color:var(--navy)}\n.btn-danger{background:#FBEDEC;color:#A63328;border:1px solid #F5D9D6}\ninput,select,textarea{background:#fff;border:1px solid var(--line);border-radius:14px;padding:11px 13px}\ninput:focus,select:focus,textarea:focus{outline:none;border-color:#9DB8F5;box-shadow:0 0 0 3px rgba(29,79,216,.10)}\n.alert{border-radius:16px}\n.alert.bad{background:#FBEDEC;border:1px solid #F5D9D6;color:#A63328}\n.nb-strip{border-radius:16px;background:#FFF8EA;border:1px solid #F2E2BF}\n#tabbar{background:#fff;border-top:1px solid var(--line);box-shadow:0 -6px 18px rgba(20,50,120,.06)}\n#tabbar a,#tabbar button{color:var(--muted)}\n#tabbar .on,#tabbar .active{color:var(--blue)}\n.pill,.badge,.chip{border-radius:99px}\ntable td,table th{font-variant-numeric:tabular-nums}\n/* home: hero + primary services (sample) */\n.sdhero{margin:10px 14px 0;background:#fff;border:1px solid #EDF2FB;border-radius:22px;box-shadow:0 10px 26px rgba(20,50,120,.09);padding:13px 15px 0;display:grid;grid-template-columns:1fr 132px;grid-template-areas:\"t ch\" \"st st\";gap:8px}\n.sdhero .sdt{grid-area:t}\n.sdhero .sdl{font-size:11px;color:var(--muted);font-weight:700}\n.sdhero .sdd{font-size:9.5px;color:var(--muted);font-weight:600;margin-top:2px}\n.sdhero .sdv{font-size:31px;font-weight:800;letter-spacing:-1px;line-height:1.2;color:var(--navy);margin-top:4px;direction:ltr;text-align:right}\n.sdhero .sdv i{font-style:normal;font-size:12px;font-weight:700;color:var(--muted);margin-inline-start:5px}\n.sdhero .sdc{display:inline-flex;align-items:center;gap:4px;margin-top:7px;background:#E7F6EF;color:#0B7A55;font-size:10px;font-weight:800;padding:3px 8px;border-radius:99px}\n.sdhero .sdc span{color:#5C8F79;font-weight:700}\n.sdhero .sdch{grid-area:ch;align-self:end}\n.sdhero .sdbars{display:flex;align-items:flex-end;gap:4px;height:66px}\n.sdhero .sdb{flex:1;background:#DCE6F9;border-radius:5px 5px 3px 3px}\n.sdhero .sdb.on{background:linear-gradient(180deg,#2A63E8,#123FA6)}\n.sdhero .sdlabs{display:flex;gap:4px;margin-top:5px}\n.sdhero .sdlabs span{flex:1;text-align:center;font-size:8px;color:var(--muted);font-weight:700}\n.sdhero .sdstats{grid-area:st;display:flex;border-top:1px solid var(--line);margin-top:9px;padding:9px 0}\n.sdhero .sdstats>div{flex:1;text-align:center;border-inline-end:1px solid var(--line)}\n.sdhero .sdstats>div:last-child{border:0}\n.sdhero .sdstats span{display:block;font-size:9.5px;color:var(--muted);font-weight:700}\n.sdhero .sdstats b{font-size:14px;font-weight:800;color:var(--navy)}\n.sdsvc{display:grid;grid-template-columns:1fr 1fr;gap:10px;padding:0 14px}\n.sdsc{display:grid;grid-template-columns:auto 1fr;grid-template-areas:\"ic t\" \"ic d\";align-items:center;gap:1px 9px;border-radius:18px;padding:11px 12px;text-align:right;border:1px solid transparent}\n.sdsc svg{grid-area:ic;width:21px;height:21px;padding:10px;box-sizing:content-box;background:#fff;border-radius:50%;box-shadow:0 3px 8px rgba(20,50,120,.10)}\n.sdsc .t{grid-area:t;font-size:13.5px;font-weight:800;color:var(--navy);align-self:end}\n.sdsc .d{grid-area:d;font-size:9.5px;color:#5D6F8C;font-weight:600;align-self:start}\n.sdsc.b1{background:#E9F0FE}.sdsc.b2{background:#E7F7EF}.sdsc.b3{background:#EFEBFC}.sdsc.b4{background:#FDF3E3}\n.sdalert{display:block;width:calc(100% - 28px);margin:10px 14px 0;background:#FFF8EA;border:1px solid #F2E2BF;border-radius:16px;padding:10px 12px;text-align:right}\n.sdalert b{display:block;font-size:11.5px;color:#7A5410;font-weight:800}\n.sdalert span{display:block;font-size:10px;color:#9A7B3A;font-weight:600;margin-top:1px}\n/* contrast fixes for the blue theme */\n.btn-gold{background:linear-gradient(150deg,#2A63E8,#123FA6);color:#fff;border:1px solid transparent;box-shadow:0 10px 22px rgba(29,79,216,.25)}\n.stb-go{background:linear-gradient(135deg,#2A63E8,#123FA6)!important;color:#fff!important;border-color:transparent!important}\n.on{background:rgba(29,79,216,.10)!important;color:var(--blue-deep)!important}\n.sd-badge{display:inline-block;font-style:normal;font-size:8.5px;font-weight:800;padding:2px 7px;border-radius:7px;margin:4px 6px 0 0;background:#E7F6EF;color:#0B7A55}\n.sd-badge.c{background:#FDF0DC;color:#A2650F}\n.sd-badge.v{background:#F1F4F9;color:#7C8BA3}\n/* shared design components: group heading, lead action, rows, chips, 3-up stats */\n.sdgh{display:flex;align-items:baseline;justify-content:space-between;padding:16px 18px 8px}\n.sdgh h2{font-size:14px;font-weight:800;color:var(--navy);margin:0}\n.sdgh span{font-size:10.5px;color:var(--muted);font-weight:700}\n.sdwrap{padding:0 14px}\n.sdstats3{display:flex;margin:10px 14px 0;background:#fff;border:1px solid #EDF2FB;border-radius:20px;box-shadow:0 6px 18px rgba(20,50,120,.06);padding:12px 0}\n.sdstats3>div{flex:1;text-align:center;border-inline-end:1px solid var(--line)}\n.sdstats3>div:last-child{border:0}\n.sdstats3 span{display:block;font-size:9.5px;color:var(--muted);font-weight:700}\n.sdstats3 b{font-size:15px;font-weight:800;color:var(--navy);font-variant-numeric:tabular-nums}\n.sdlead{display:flex;align-items:center;gap:11px;width:100%;background:linear-gradient(150deg,#2A63E8,#123FA6);border-radius:20px;padding:14px;color:#fff;text-align:right;box-shadow:0 10px 24px rgba(29,79,216,.25)}\n.sdlead .ic{width:42px;height:42px;border-radius:14px;background:rgba(255,255,255,.18);display:grid;place-items:center;flex:none}\n.sdlead .ic svg{width:20px;height:20px;stroke:#fff}\n.sdlead .tx{flex:1;min-width:0}\n.sdlead .tx b{display:block;font-size:15px;font-weight:800}\n.sdlead .tx i{display:block;font-style:normal;font-size:10.5px;opacity:.85;margin-top:2px;font-weight:600}\n.sdlead .go{font-size:20px;opacity:.8}\n.sdrows{background:#fff;border:1px solid #EDF2FB;border-radius:20px;margin:0 14px;overflow:hidden;box-shadow:0 6px 18px rgba(20,50,120,.06)}\n.sdrow{display:flex;align-items:center;gap:11px;width:100%;padding:13px 14px;border-bottom:1px solid #F1F5FC;text-align:right;background:#fff}\n.sdrow:last-child{border-bottom:0}\n.sdrow .ic{width:38px;height:38px;border-radius:12px;background:#F1F5FC;display:grid;place-items:center;flex:none}\n.sdrow .ic svg{width:18px;height:18px;stroke:var(--blue-deep)}\n.sdrow .tx{flex:1;min-width:0}\n.sdrow .tx b{display:block;font-size:13px;font-weight:800;color:var(--navy)}\n.sdrow .tx i{display:block;font-style:normal;font-size:10px;color:var(--muted);margin-top:2px;font-weight:600}\n.sdrow .go{font-size:18px;color:#B9C6DE}\n.sdchips{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px}\n.sdchip{display:flex;align-items:center;gap:7px;background:#fff;border:1px solid #EDF2FB;border-radius:14px;padding:10px 11px;text-align:right;box-shadow:0 2px 8px rgba(20,50,120,.04)}\n.sdchip svg{width:16px;height:16px;stroke:var(--blue-deep);flex:none}\n.sdchip span{font-size:11px;font-weight:700;color:var(--navy);line-height:1.3}\n/* final contrast/hierarchy fixes */\n.btn-gold{background:linear-gradient(150deg,#2A63E8,#123FA6)!important;color:#fff!important;border:1px solid transparent!important;box-shadow:0 10px 22px rgba(29,79,216,.25)!important}\n.au-tab{color:var(--muted)}\n.au-tab.on{background:#fff!important;color:var(--blue-deep)!important;box-shadow:0 2px 8px rgba(20,50,120,.08)}\n.au-tabs{background:#EDF2FB;border-radius:14px;padding:3px}\n.seg button.on,.cal-day.on,.pv-tab.on,.paper-pick.on,.inv-btn.on{background:var(--blue)!important;color:#fff!important;border-color:var(--blue)!important}\n/* neutral note strip (no leftover gold tint) */\n.nb-strip{background:#EEF3FC!important;border:1px solid #DCE7FB!important;color:#31456B!important}\n.nb-strip b,.nb-strip strong{color:#12325E}\n/* neutral note block */\n.note{background:#EEF3FC!important;border:1px solid #DCE7FB!important;color:#31456B!important}\n/* invoice row: amount and status stacked, no crowding */\n.amtwrap{display:flex;flex-direction:column;align-items:flex-start;gap:5px;min-width:88px;flex:0 0 auto}\n.amtwrap .sd-badge{margin:0;font-size:10.5px;padding:2px 8px}\n/* payment method selected = blue */\n.pay-pick.on{border:2px solid #1D4FD8!important;background:#EEF3FC!important;color:#0F3AA8!important}\n.pay-pick.on svg{stroke:#0F3AA8!important}\n/* blue focus rings (no gold glow) */\n.field input:focus,.field select:focus,.field textarea:focus,.lf input:focus,.sm-field input:focus{border-color:#1D4FD8!important;box-shadow:0 0 0 3px rgba(29,79,216,.16)!important}\n.set-card.on,.font-row.on{border-color:#1D4FD8!important;background:#EEF3FC!important}\n.helpbtn{background:#EEF3FC!important;border-color:#DCE7FB!important;color:#0F3AA8!important}\n.sd-badge.rowb{align-self:flex-start;margin-top:4px;font-size:10.5px;padding:2px 8px}\n";(d.head||d.documentElement).appendChild(s);}catch(e){}})();
