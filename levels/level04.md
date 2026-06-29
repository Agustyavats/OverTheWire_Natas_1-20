# Natas 4

## Objective

Access the protected content on Natas 4 and retrieve the password for `natas5`. Direct navigation returns *"Access denied"* even with valid HTTP Basic Auth credentials.

---

## Vulnerability Category

**Broken Access Control** — Referer header used as authorization

---

## Recon Process

**Browser observations**

- Visiting the page shows "Access denied" despite correct login.
- No forms or obvious parameters on the page.

**Burp observations**

- Captured the GET request in Burp Suite.
- Noticed the application likely checks the **`Referer`** HTTP header — a common (flawed) pattern to ensure users "came from" an authorized page.

**Hypothesis**

If authorization depends on Referer, spoofing that header should satisfy the check. Referer is client-controlled and trivially forgeable.

**Test request**

```http
GET / HTTP/1.1
Host: natas4.natas.labs.overthewire.org
Authorization: Basic <base64(natas4:PASS)>
Referer: http://natas4.natas.labs.overthewire.org/
```

---

## Vulnerability Analysis

The server granted access only when `Referer` matched an expected value. Headers sent by the browser (or Burp) are **attacker-controlled** unless cryptographically verified.

**Developer mistake:** Using Referer as an authentication/authorization mechanism.

**OWASP mapping:** **A01:2021 – Broken Access Control**

---

## Step-by-Step Solution

### Burp Suite

1. Send the denied request to **Repeater**.
2. Add or modify the header:

```http
Referer: http://natas4.natas.labs.overthewire.org/
```

3. Resend — the response body now contains the password.


---

## Explanation

The `Referer` header (historically misspelled in the RFC) indicates the previous page URL. Browsers set it automatically on navigation, but CLI tools and proxies can set any value. Server-side code resembling:

```php
if ($_SERVER['HTTP_REFERER'] != 'http://natas4.natas.labs.overthewire.org/') {
    die("Access denied");
}
```

…is security through obscurity. It blocks direct URL access but not intentional header manipulation.

```mermaid
flowchart LR
    A[Attacker crafts GET] --> B[Adds forged Referer]
    B --> C[Server checks Referer only]
    C --> D[Access granted]
```

---

## Prevention

- Never use Referer, User-Agent, or X-Forwarded-For as auth signals alone.
- Enforce **server-side session tokens** tied to authenticated users.
- Use CSRF tokens for state-changing actions (Referer checks are a weak CSRF mitigation).

**OWASP:** Access control decisions must use server-side session data the user cannot forge.

---

## Skills Practiced

- ✔ HTTP headers
- ✔ Burp Suite Repeater
- ✔ cURL
- ✔ Broken access control testing

---

## Real World Scenario

Legacy admin panels sometimes check `Referer` contains `/admin/` before serving JSON APIs. Attackers bypass this instantly with Burp or fetch APIs directly — often leading to IDOR or data leaks on "protected" endpoints.

**Example:** A photo deletion endpoint returned 403 without Referer but executed DELETE when the header was set to the gallery page URL.

---

## References

- [RFC 7231 — Referer Header Field](https://www.rfc-editor.org/rfc/rfc7231#section-5.5.2)
- [OWASP — Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [PortSwigger — Referer-based access control](https://portswigger.net/web-security/access-control)
