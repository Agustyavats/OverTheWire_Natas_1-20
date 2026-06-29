# Natas 9

## Objective

Read the password for `natas10` using a page that displays file contents based on a `filename` parameter.

---

## Vulnerability Category

**Local File Inclusion / Arbitrary File Read**

---

## Recon Process

**Browser observations**

- Page shows content from a password file path.
- **`filename`** GET parameter controls which file is read.

**Source code analysis**

```php
$file = urldecode($_GET['filename']);
if (preg_match('/\.\./', $file)) {
    die("Hacking attempt detected!");
}
echo file_get_contents($file);
// str_replace masks filename string inside output
```

**Key details**

- `../` is blocked by regex.
- Output replaces occurrences of the literal `filename` parameter value inside the file content — a filter meant to hide the path string if it appears in the file.
- Absolute paths without `..` may still work.

**Hypothesis**

Request `/etc/natas_webpass/natas10` directly — no traversal needed — and ensure the `filename` value does not appear inside the password file (so `str_replace` does not strip the secret).

---

## Vulnerability Analysis

`file_get_contents()` accepts any path the web server user can read. Blacklisting `../` does not block **absolute paths**.

The `str_replace` trick only removes the exact filename string from output — if that string is not in the file body, the password leaks unchanged.

**Developer mistake:** Partial path validation + flawed output sanitization.

**OWASP mapping:** **A03:2021 – Injection**

---

## Step-by-Step Solution

### Browser

```
http://natas9.natas.labs.overthewire.org/?filename=/etc/natas_webpass/natas10
```

### cURL

```bash
curl -s -u natas9:YOUR_PASS \
  "http://natas9.natas.labs.overthewire.org/?filename=/etc/natas_webpass/natas10"
```

### Alternative consideration

If `str_replace` removes content when filename matches file text, append junk that is stripped by `urldecode` but changes the replace needle — e.g., null-byte tricks on older PHP (not always applicable on modern PHP).

---

## Explanation

On Linux, absolute paths start at `/`. The filter only blocks two-dot segments — `/etc/passwd` and `/etc/natas_webpass/natas10` contain no `../` substring. PHP reads the file and echoes it. This demonstrates why **allowlists beat blacklists**.

```mermaid
flowchart TD
    A[filename=/etc/natas_webpass/natas10] --> B{preg_match ../ ?}
    B -->|No match| C[file_get_contents]
    C --> D[Echo password]
```

---

## Prevention

```php
$allowed = '/var/www/data/report.txt';
$requested = realpath($_GET['filename']);
if ($requested !== $allowed) {
    http_response_code(403);
    exit;
}
echo file_get_contents($requested);
```

- Map identifiers to files server-side (`id=1` → `reports/1.pdf`).
- Use `realpath()` and prefix validation.
- Never pass user strings directly to `file_get_contents()`.

---

## Skills Practiced

- ✔ LFI / arbitrary file read
- ✔ Regex filter bypass thinking
- ✔ PHP `file_get_contents`
- ✔ Source code review

---

## Real World Scenario

Log viewers and download endpoints (`?file=report.pdf`) frequently allow absolute path reads when developers only strip `../` but permit `/etc/` paths or Windows `C:\` paths.

**Example:** `GET /download?path=/var/log/apache2/access.log` exposed logs containing session tokens.

---

## References

- [OWASP — Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal)
- [PortSwigger — File path traversal](https://portswigger.net/web-security/file-path-traversal)
- [OverTheWire Natas](https://overthewire.org/wargames/natas/)
