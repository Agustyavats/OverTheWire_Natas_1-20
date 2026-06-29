# Natas 3

## Objective

Obtain the password for `natas4`. The main page offers no obvious clues — recon must extend beyond the homepage.

---

## Vulnerability Category

**Information Disclosure** — sensitive path revealed in `robots.txt`

---

## Recon Process

**Browser observations**

- Standard welcome page with no credentials in source.

**What I inspected**

- Checked **`/robots.txt`** — a standard first step in web recon.
- `robots.txt` is meant for search engine crawlers but is publicly readable by anyone.

**Hypothesis**

Developers sometimes list "secret" directories in `Disallow` entries, incorrectly believing this hides them from attackers.


**Sample response**

```
User-agent: *
Disallow: /s3cr3t/
```

---

## Vulnerability Analysis

`robots.txt` disclosed a hidden path (`/s3cr3t/`). The directory itself had no access control.

**Developer mistake:** Using `robots.txt` as a security mechanism. It is a voluntary convention for crawlers, not an authorization layer.

**OWASP mapping:** **A05:2021 – Security Misconfiguration**

---

## Step-by-Step Solution

### Step 1 — Read robots.txt


### Step 2 — Browse disallowed path


The file lists credentials for the next level.

### Browser

1. Visit `/robots.txt`.
2. Follow the disallowed URL manually.
3. Open `users.txt`.

---

## Explanation

The Robots Exclusion Protocol tells compliant bots which paths to skip when indexing. Malicious actors and security tools ignore it entirely. Listing `/s3cr3t/` is equivalent to posting a sign that says "don't look here" — which draws attention to exactly that location.

---

## Prevention

| Do | Don't |
|----|-------|
| Authenticate sensitive paths | List secret URLs in `robots.txt` |
| Block unauthorized requests server-side | Assume obscurity protects admin panels |
| Use `noindex` meta tags where appropriate | Rely on crawlers to enforce security |

---

## Skills Practiced

- ✔ HTTP
- ✔ Web recon methodology
- ✔ robots.txt analysis
- ✔ cURL

---

## Real World Scenario

Pen testers routinely check `/robots.txt` and find `/admin/`, `/staging/`, `/api/internal/`, or `/backup/`. These entries save hours of blind fuzzing — they are a gift to attackers.

**Example:** A fintech app's `robots.txt` contained `Disallow: /merchant-settlement-reports/` — a path that returned unauthenticated CSV exports.

---

## References

- [RFC 9309 — Robots Exclusion Protocol](https://www.rfc-editor.org/rfc/rfc9309.html)
- [OWASP — Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [OverTheWire Natas](https://overthewire.org/wargames/natas/)
