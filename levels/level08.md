# Natas 8

## Objective

Submit the correct encoded value through a form to retrieve the password for `natas9`. The page encodes a secret using a fixed pipeline before comparing it to user input.

---

## Vulnerability Category

**Encoding / Obfuscation** — reversible transformation mistaken for protection

---

## Recon Process

**Browser observations**

- Form asks for an encoded string; wrong input shows failure message.
- **View source** exposes PHP encoding logic.

**Source code analysis**

```php
$encodedSecret = bin2hex(base64_encode($secret));
if ($encodedSecret === $_POST['input']) {
    // reveal password
}
```

Pipeline: **secret → base64 → binary → hex string**.

**Hypothesis**

Encoding is deterministic and reversible. Recover `$secret` by inverting: **hex decode → base64 decode**.

---

## Vulnerability Analysis

The developer assumed an encoded value is hidden from attackers. Encoding provides **zero confidentiality** — anyone who sees the algorithm (or the encoded output) can reverse it.

**Developer mistake:** Confusing encoding with encryption.

**OWASP mapping:** **A02:2021 – Cryptographic Failures**

---

## Step-by-Step Solution

### Step 1 — Extract encoded string from source

From page source, copy the hardcoded hex string assigned to `$encodedSecret`.

### Step 2 — Reverse the pipeline

**Python**

```python
import base64

encoded_hex = "PASTE_HEX_FROM_SOURCE"

# hex → bytes → base64 decode → plaintext
raw = bytes.fromhex(encoded_hex)
secret = base64.b64decode(raw)
print(secret.decode())
```

**Terminal (manual)**

```bash
# Replace HEX with value from source
echo 'HEXSTRING' | xxd -r -p | base64 -d
```

### Step 3 — Submit via form

POST the decoded plaintext as `input`:

```bash
curl -s -u natas8:YOUR_PASS \
  -d "input=DECODED_VALUE" \
  http://natas8.natas.labs.overthewire.org/
```

Or use the browser form with the decoded value.

---

## Explanation

| Step (encoding) | Function | Reverse |
|-----------------|----------|---------|
| 1 | `base64_encode()` | `base64_decode()` |
| 2 | `bin2hex()` | `hex2bin()` / `xxd -r -p` |

Base64 represents binary as ASCII; hex represents bytes as nibbles. Neither uses a secret key. Knowing `$encodedSecret` from source makes offline reversal trivial — no brute force required.

---

## Prevention

- Do not protect secrets with encoding alone.
- Use **authenticated encryption** (AES-GCM) with keys stored in HSM/vault.
- Never embed encoded secrets in client-visible source.
- Compare secrets using **`hash_equals()`** on hashed values, not reversible encodings.

---

## Skills Practiced

- ✔ Base64 / hex decoding
- ✔ Python scripting
- ✔ PHP source review
- ✔ Cryptographic concepts (encoding vs encryption)

---

## Real World Scenario

API tokens sent as Base64 "API keys" (`Authorization: Basic dXNlcjpwYXNz`) decode instantly. Developers sometimes hex-encode session IDs thinking it adds security — pen testers decode them in seconds.

**Example:** Mobile app obfuscated a license key with Base64 + ROT13; reversing both layers unlocked premium features.

---

## References

- [OWASP — Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
- [RFC 4648 — Base64](https://www.rfc-editor.org/rfc/rfc4648)
- [PHP — bin2hex / hex2bin](https://www.php.net/manual/en/function.bin2hex.php)
