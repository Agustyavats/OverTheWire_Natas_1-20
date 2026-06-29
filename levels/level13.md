# Natas 13

## Objective

Forge an admin cookie on Natas 13 — structurally similar to Level 11 but with additional output encoding that does **not** fix the crypto flaw.

---

## Vulnerability Category

**Broken Cryptography** — XOR encryption with misleading presentation layer

---

## Recon Process

**Browser observations**

- Same guest/admin pattern as Natas 11.
- Cookie value displayed through **`htmlentities()`** in source — cosmetic only.

**Source code analysis**

```php
$data = xor("natas13", $key);
setcookie("data", $data);
// comparison: xor("admin", $key) === $_COOKIE['data']
```

Output encoding (`htmlentities`) prevents XSS when printing the cookie — it does **not** change cookie bytes sent to the client or the XOR logic.

**Hypothesis**

Reuse the Natas 11 XOR key recovery technique: known plaintext `natas13` + captured cookie → forge admin cookie.

---

## Vulnerability Analysis

Developers added presentation-layer encoding while leaving the underlying **broken XOR cookie scheme** intact. Security controls must protect data in transit and at rest — HTML encoding only affects how data renders in the browser.

**Developer mistake:** Addressing symptom (XSS in debug output) while ignoring root cause (client-side authorization via forgeable cookie).

**OWASP mapping:** **A02:2021 – Cryptographic Failures** + **A07 – Authentication Failures**

---

## Step-by-Step Solution

### Step 1 — Extract hex cookie

From DevTools or Burp — note it may appear entity-encoded in HTML source but the raw cookie is hex.

### Step 2 — Python key recovery

```python
def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

cookie = bytes.fromhex("PASTE_RAW_HEX_COOKIE")
plain = b"natas13"

key = xor_bytes(cookie, plain.ljust(len(cookie), b"\x00")[:len(cookie)])
admin = xor_bytes(b"admin".ljust(len(cookie), b"\x00")[:len(cookie)], key)
print(admin.hex())
```

Adjust padding to match source implementation (often pad to fixed block with null bytes).

### Step 3 — Replace cookie and refresh

```bash
curl -s -u natas13:YOUR_PASS \
  -H "Cookie: data=FORGED_HEX" \
  http://natas13.natas.labs.overthewire.org/
```

---

## Explanation

`htmlentities()` transforms `<`, `>`, `&`, quotes for HTML context. The HTTP `Cookie` header still carries raw hex. XOR remains reversible with one known plaintext/ciphertext pair — identical weakness to Natas 11.

---

## Prevention

| Layer | Fix |
|-------|-----|
| Authorization | Server-side session store |
| Cookie contents | Opaque session ID only |
| Crypto | AES-GCM + HMAC or framework session middleware |
| Output | HTML encode on display *and* fix auth design |

Do not assume output encoding secures authentication tokens.

---

## Skills Practiced

- ✔ XOR cryptanalysis
- ✔ Cookie forging
- ✔ Understanding encoding vs encryption vs output escaping
- ✔ Python

---

## Real World Scenario

Teams add `htmlspecialchars` to dashboard output while leaving JWTs with `alg:none` or unsigned claims — pen testers ignore presentation fixes and attack the trust model directly.

**Example:** Admin flag stored in Base64 JSON cookie; HTML entity encoding on the debug page did not prevent tampering with the actual cookie header.

---

## References

- [OWASP — Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP — XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OverTheWire Natas](https://overthewire.org/wargames/natas/)
