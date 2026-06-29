# Natas 2

## Objective

Find the password for `natas3`. The page appears empty — "There is nothing on this page" — suggesting the answer is not in visible content.

---

## Vulnerability Category

**Information Disclosure** — unlinked but accessible resources

---

## Recon Process

**Browser observations**

- Blank-looking page with a tiny tracking pixel image.
- Page source reveals an HTML comment and a reference to `/files/pixel.png`.

**What I inspected**

- Viewed page source for hints about other paths.
- Changed the URL manually from `pixel.png` to guess common filenames (`users.txt`, `user.txt`, `password.txt`).

**Source analysis**

The comment in source suggested looking elsewhere on the server — not everything is linked in the navigation.

**Hypothesis**

Administrators often upload "private" files into web-accessible directories without linking them. If `/files/` exists for the pixel, other files may live in the same folder.

---

## Vulnerability Analysis

The password file was stored in a **web-accessible directory** without authentication, protected only by obscurity (no hyperlink).

**Developer mistake:** Assuming "unlisted" equals "unreachable." Any predictable path can be guessed or brute-forced.

**OWASP mapping:** **A01:2021 – Broken Access Control** — missing authorization on static resources.

---

## Step-by-Step Solution

### Browser

1. Log in to Natas 2.
2. View source; note the `/files/` path.
3. Navigate to:

```
http://natas2.natas.labs.overthewire.org/files/users.txt
```


Output contains lines like `natas3:<password>`.

---

## Explanation

Web servers map URL paths to filesystem directories. Every file in a public document root is potentially fetchable unless the server explicitly denies access (`.htaccess`, nginx rules, auth middleware). A 1×1 pixel proves the `/files/` directory is served; filename guessing completes the exploit.

```mermaid
flowchart LR
    A[Browser requests /files/users.txt] --> B[Web server]
    B --> C[Reads file from disk]
    C --> D[Returns plaintext to client]
```

---

## Prevention

- Store sensitive files **outside** the web root.
- Enforce authentication on download endpoints.
- Use unpredictable filenames only as defense-in-depth — not as primary protection.
- Disable directory listing and monitor access logs for probing.

**OWASP:** Implement proper access control checks on every request for sensitive resources.

---

## Skills Practiced

- ✔ HTTP
- ✔ Directory / path enumeration
- ✔ Source code review
- ✔ cURL

---

## Real World Scenario

Backup files (`db.sql.bak`, `config.php.old`) and admin panels at `/admin/` without login are classic findings. Attackers use wordlists (SecLists, dirbuster) to discover unlinked paths that developers forgot about after deployments.

**Example:** `/uploads/invoices/2024-internal-pricing.pdf` was accessible without login because the folder inherited public read permissions.

---

## References

- [OWASP — Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OverTheWire Natas](https://overthewire.org/wargames/natas/)
- [PortSwigger — Access control vulnerabilities](https://portswigger.net/web-security/access-control)
