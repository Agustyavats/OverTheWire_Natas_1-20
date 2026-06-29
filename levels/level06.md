# Natas 6

## Objective

Find the password for `natas7`. The page shows a login form, but credentials are not the intended path — the source code points elsewhere.

---

## Vulnerability Category

**Source Code Disclosure** — sensitive include file directly accessible

---

## Recon Process

**Browser observations**

- Login form present; wrong approach for this level.
- **View source** reveals PHP logic and references to an included file.

**Source code analysis**

```php
include "includes/secret.inc.php";
```

The application depends on a file under `/includes/` that likely contains the next password.

**Hypothesis**

PHP include files (`.inc.php`) are not meant to be served as static text, but misconfigured servers often deliver them verbatim when requested directly.


---

## Vulnerability Analysis

`secret.inc.php` was **directly readable over HTTP**, exposing credentials and application secrets.

**Developer mistake:** Placing sensitive files inside the web root without denying direct HTTP access.

**OWASP mapping:** **A05:2021 – Security Misconfiguration** / **A01 – Broken Access Control**

---

## Step-by-Step Solution

### Browser

Navigate directly to:

```
http://natas6.natas.labs.overthewire.org/includes/secret.inc.php
```

### Terminal

```bash
curl -s -u natas6:YOUR_PASS \
  http://natas6.natas.labs.overthewire.org/includes/secret.inc.php
```

The response contains PHP source or comments with `$password = "..."` for the next level.

---

## Explanation

When Apache/nginx receives a request for a `.php` file, the PHP interpreter normally executes it. Certain configurations, missing handlers, or files without opening `<?php` tags may return raw content. Even when executed, poorly written includes sometimes echo secrets. Either way, **secrets must not live in web-accessible paths**.

```mermaid
flowchart TD
    A[Attacker requests /includes/secret.inc.php] --> B{Server config}
    B -->|Executes PHP| C[May still leak via errors/output]
    B -->|Serves as text| D[Full source disclosure]
```

---

## Prevention

- Store includes **outside** the document root.
- Configure web server to **deny** access to `/includes/`, `.inc`, `.bak`, `.git`.
- Never hardcode passwords in source files — use secret managers or environment variables.
- Run periodic scans for exposed `.env`, `.inc.php`, and backup files.

---

## Skills Practiced

- ✔ PHP source review
- ✔ Path enumeration
- ✔ Information disclosure
- ✔ HTTP / cURL

---

## Real World Scenario

Git repos, `.env` files, and `config.inc.php` are among the most common critical findings in bug bounty programs. Automated tools (trufflehog, githack) continuously scan for these exposures.

**Example:** `https://target.com/app/config/database.inc.php` returned DB credentials because the file extension was not mapped to PHP-FPM.

---

## References

- [OWASP — Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [PHP Manual — include](https://www.php.net/manual/en/function.include.php)
- [OverTheWire Natas](https://overthewire.org/wargames/natas/)
