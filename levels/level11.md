# Natas 11

## Objective

Escalate from guest to admin by manipulating an encrypted cookie, then retrieve the password for `natas12`.

---

## Vulnerability Category

**Broken Cryptography** — repeating-key XOR "encryption"

---

## Recon Process

**Browser observations**

- Page greets you as a regular user; admin sees the password.
- A **`data`** cookie holds a long hex string.

**Source code analysis**

```php
function xor($data, $key) {
    // repeating key XOR, output as hex
}
$data = xor("natas12", $key);  // default cookie
if ($data === xor("admin", $key)) {
    // show password
}
```

The cookie is **`xor(plaintext, secret_key)`** encoded as hex — not AES, not HMAC.

**Hypothesis**

XOR with a repeating key is reversible if you know any plaintext/ciphertext pair. Recover the key from the default cookie (`natas12`), then encrypt `admin`.

---

## Vulnerability Analysis

Custom XOR schemes without proper key management are trivially breakable when:

1. Plaintext is predictable (`natas12`).
2. Same key encrypts all values.
3. Cookie is client-controlled.

**Developer mistake:** Rolling custom crypto instead of using server-side sessions or standard libraries (`openssl_encrypt`, signed JWTs).

**OWASP mapping:** **A02:2021 – Cryptographic Failures**

---

## Step-by-Step Solution

### Step 1 — Capture cookie

From browser DevTools or Burp, copy the hex `data` cookie value.

### Step 2 — Recover key (Python)

```python
def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

cookie_hex = "PASTE_COOKIE_HEX"
cookie = bytes.fromhex(cookie_hex)
known_plain = b"natas12"

key = xor_bytes(cookie, known_plain)
admin_cookie = xor_bytes(b"admin", key)
print(admin_cookie.hex())
```

Pad `admin` to match key length if the implementation pads plaintext — align with source (often padded with nulls to key length).

### Step 3 — Set forged cookie

**Burp Repeater**

```http
GET / HTTP/1.1
Host: natas11.natas.labs.overthewire.org
Cookie: data=FORGED_HEX_VALUE
Authorization: Basic ...
```

**Browser**

Use a cookie editor extension to replace `data` with the forged hex value and refresh.

---

## Explanation

Repeating-key XOR: `cipher[i] = plain[i] ^ key[i % keylen]`.

If `plain` is known, `key[i] = cipher[i] ^ plain[i]`. Reusing that key on `"admin"` produces a valid admin cookie. This is a **many-time pad** failure — the fundamental reason one-time pads must never reuse keys.

```mermaid
flowchart TD
    A[Known plain: natas12] --> B[XOR with cookie bytes]
    B --> C[Recover repeating key]
    C --> D[XOR key with admin]
    D --> E[Forge admin cookie]
```

---

## Prevention

- Store session state **server-side**; cookies should hold opaque random session IDs.
- If signing cookies, use **HMAC-SHA256** or encrypted tokens (AES-GCM) with keys rotated from a vault.
- Never implement custom ciphers.

**OWASP:** Use well-vetted libraries; do not invent encryption.

---

## Skills Practiced

- ✔ Cookie manipulation
- ✔ XOR cryptanalysis
- ✔ Python scripting
- ✔ Burp Suite

---

## Real World Scenario

Legacy apps encrypt `role=guest` in cookies with weak XOR or ECB-AES. Forging `role=admin` after known-plaintext analysis is a textbook CTF and pentest technique — often faster than SQLi.

**Example:** A shopping site encrypted `isPremium=0` in a cookie; flipping bits upgraded accounts without payment.

---

## References

- [OWASP — Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [PortSwigger — Cookie-based authentication](https://portswigger.net/web-security/authentication)
- [OverTheWire Natas](https://overthewire.org/wargames/natas/)
