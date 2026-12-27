# Code guide — Cryptography Lab

## Layout

```
Crypto-Lab.html        ← the built artefact (never edited by hand)
build.mjs              ← merges template + styles + libraries + stations
template.html          ← shell with three placeholders
styles.css             ← all styling
core.js                ← engine: routing, i18n, controls, canvas stage
crypto-lib.js          ← bytes, GF(2^8), AES, modes, ChaCha20
crypto-hash.js         ← SHA-256, SHA-1, HMAC, HKDF, PBKDF2, scrypt
crypto-argon.js        ← BLAKE2b, Argon2id, Poly1305
crypto-pk.js           ← BigInt math, RSA, DH, P-256, Shamir, Schnorr, MT19937
crypto-ui.js           ← shared drawing, tables and log helpers
station-NNN-*.js       ← one station per file
mkreadme.py            ← regenerates the README station table
```

## Build

```bash
node build.mjs      # → Crypto-Lab.html
```

Order matters: libraries first (stations use `CR` and `CU`), then `core.js` (defines `LAB`), then stations (each calls `LAB.define`).

## Station anatomy

```js
LAB.define({
  id: 'slug', num: 12, category: 'symmetric',
  icon: '<svg …>',
  title: { ar: '…', en: '…' },
  subtitle: { ar: '…', en: '…' },
  card: { ar: '…', en: '…' },
  fact: { ar: '…', en: '…' },
  tryThis: { ar: '…', en: '…' },
  schematic: true,
  source: { label: '…', url: '…' },
  init: function (api) {
    var st = api.stage({ ratio: 0.5 });
    var m = api.metric({ label: { ar: '…', en: '…' } });
    api.ui.slider(api.panel, { … });
    api.ui.text(api.panel, { … });
    CU.action(api.panel, 'Break it', function () { … }, 'danger');
    api.setTakeaway('…');
    api.anim(function () { draw(); });
  }
});
```

## Standing rules

1. **Every number comes from code that ran**, never typed by hand.
2. **Simplifications are declared** in the station text and in `SOURCES.md`.
3. **Arabic comments** on each function and each block doing real work.
4. **Security:** this is teaching code. It is not constant-time and must not be used to protect anything real.
5. **Language:** every visible string is `{ar, en}` or goes through `api.t(ar, en)`.
