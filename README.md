# Cardcheck

A single web page that checks an ID card whose QR code holds an SD-JWT VC
(selective-disclosure JSON Web Token credential). It reads the code with the
camera or from a photo, checks the issuer's signature with a public key you
supply, and shows the holder's photo and details so you can compare them with
the card and the person in front of you.

Everything happens in the browser. The page makes no network requests, keeps
nothing after it is closed, and also works when saved and opened from disk.

## Using it

1. **Scan card.** Point the camera at the large code on the card, or choose
   a photo of the card (the whole card is fine; it can be tilted), or paste the
   code's text. You can also drop files anywhere on the page or paste with
   Ctrl+V / Cmd+V.
2. **Add the issuer's key (only if asked).** The page needs the public key of the
   organisation that issued the card. Get it from the issuer, for example their
   website. Never use a key handed to you by the person showing the card.
   Accepted: a JWKS or JWK (`.json`), a PEM public key, a signer certificate,
   and a CA certificate. You can choose several files at once. The key stays
   loaded for the next card until you remove it or close the page. Private keys
   are refused and never kept.
3. **Read the result.** The verdict comes first, then the photo and details.

### What the verdicts mean

| Verdict | Meaning |
| --- | --- |
| **Verified** | The card was signed with the issuer key you supplied, nothing in it was changed, every disclosed detail matches the signed digests, and it is within its validity dates. |
| **Not verified** | Something failed: the signature, a changed or added detail, the dates, the certificate chain, or the format. The page says which, in plain words. No photo is shown and nothing on the card should be relied on. |
| **Issuer key needed** | The code was read, but there is no key yet. Add the issuer's key; the card is checked again without rescanning. |
| **Issuer not confirmed** | The card was not signed with the issuer key you added. Do not accept it unless a key you get from this card's issuer confirms it. |
| **Signed, but signer not confirmed** | The card carries its own certificate and its signature is correct, but nothing you supplied confirms that certificate belongs to the issuer. Add the issuer's CA certificate or key. This is never shown as good. |

"Could not read the code" and "Not an ID card code" are not verdicts about the
card: they mean the page could not get a card out of the picture.

### What "Verified" does not mean

- **It does not prove the person in front of you is the holder.** Compare the
  photo and details with the person and the printed card yourself.
- **It does not check revocation.** The page never contacts the issuer, so a card that was
  later cancelled can still verify. A card that carries a status reference gets
  a note saying so.
- **It is only as trustworthy as the key you supplied.** If the key did not come
  from the issuer, the result means nothing. A JWKS that contains its own
  certificate chain is trusted as a file, not as an independent anchor.
- **A CA certificate from another issuer is set aside, not failed on,** when you
  also added this card's own signer key or certificate. The page says so in a
  note. A CA certificate with the same name as the card's CA is never set aside:
  if the chain does not hold together, the card is refused.
- **Key binding is not checked.** If the code ends with a holder key-binding
  JWT, the page says so but does not verify it.
- Hidden details (selective disclosure) are not shown; the page says how many
  there may be ("up to N", since issuers may add decoy digests).

## What is checked

- Strict parsing: compact SD-JWT form, canonical base64url, strict UTF-8, JSON
  without duplicate keys, size and depth limits.
- Header: `typ` is `dc+sd-jwt` (`vc+sd-jwt` is accepted with a note); `alg` is
  ES256, ES384, ES512, EdDSA or Ed25519 and matches the key's type and curve;
  `none`, HMAC and anything else are refused, as is `crit`.
- Key choice: the header `kid` is matched against the supplied key's `kid`, its
  RFC 7638 thumbprint, the SHA-256 of its certificate, and `x5t#S256`. A key
  that names itself differently is refused. A bare PEM public key has no name
  and is tried.
- Certificates: the signer certificate is checked for validity dates, that it is
  not a CA, and for the digitalSignature key usage; a supplied CA must issue it
  (signature, names, basic constraints, keyCertSign, path length, dates).
  A certificate in a JWK's `x5c` must hold the same key as the JWK.
- Disclosures (RFC 9901 section 7.1): `_sd_alg` sha-256, sha-384 or sha-512;
  nested `_sd` and array elements; repeated digests, repeated or unreferenced
  disclosures, reserved names, name collisions and disclosed registered claims
  (`iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `status`) are refused.
- Claims: `vct` is a non-empty string; `exp`, `nbf` and `iat` are numbers and
  are checked with 60 seconds of clock tolerance.
- Photo: a `portrait`, `picture`, `photo`, `face` or `image` claim holding
  JPEG, PNG, WebP or JPEG 2000, as base64, base64url or a data URI, on its own
  or inside an ISO/IEC 39794-5 or ISO/IEC 19794-5 face record. URLs are never
  loaded. A photo that cannot be decoded does not change the verdict; the page
  says it could not be shown.

## Privacy and safety

- One self-contained file, `dist/index.html`, with every script, style and
  WebAssembly module inlined.
- A Content Security Policy in the page allows only its own hashed script and
  style, WebAssembly, images from `data:` and `blob:`, the camera stream, and a
  worker created from the page's own script. `connect-src` is `'none'`, so the
  page cannot send anything anywhere.
- Card text is only ever inserted as text, never as HTML. No storage, cookies,
  analytics or fonts from elsewhere.

## Offline use

Save `dist/index.html` (or the published page) to the device and open it. It
works from `file://`. The camera needs a secure context: the published
`https://` page (it still makes no requests after loading), `localhost`, or a
file opened in a browser that treats local files as secure (Chrome does). Where
the camera is not available, choose a photo instead.

## Build and test

Node.js 24 and npm are required. The browser tests use the installed Google
Chrome through `playwright-core` (no browser download).

```sh
npm ci            # exact versions from package-lock.json; install scripts are disabled
npm test          # type check, build, unit tests, browser tests
npm run build     # writes dist/index.html and dist/THIRD-PARTY-NOTICES.txt
```

The build is reproducible: the same sources and lock file give the same bytes,
and CI checks that the committed `dist/` equals a fresh build before publishing
it to GitHub Pages (Settings > Pages > Source: GitHub Actions).

Tests generate every card, key, certificate, photo and QR code at run time with
throwaway keys. Cards are also issued with the independent
`@sd-jwt/sd-jwt-vc` library and cross-checked. The browser tests load the page
over a local HTTP server and from `file://`, read a version-38 QR code, decode a
JPEG 2000 photo inside a 39794-5 record, assert that no request leaves the page
and that there are no CSP violations, and drive the camera with Chrome's fake
video capture.

## Limits

- Only SD-JWT VCs. No mdoc/mDL, no W3C VC-JWT, no online status or revocation.
- Signature algorithms: ES256, ES384, ES512, EdDSA (Ed25519). RSA is not
  accepted. Ed25519 and P-521 depend on the browser's WebCrypto support.
- ISO/IEC 19794-5 records other than the 2005 format are searched for an image
  signature rather than fully parsed.
- No automatic face matching: a person compares the photo.
- The camera needs a secure context; where a browser refuses it, use a photo.

## Licence

MIT, see [LICENSE](LICENSE). Third-party licences for everything bundled into
the page, including the code compiled into WebAssembly (zxing-cpp, OpenJPEG,
stb, Emscripten), are in `dist/THIRD-PARTY-NOTICES.txt` and shown under
"Third-party licences" at the foot of the page.
