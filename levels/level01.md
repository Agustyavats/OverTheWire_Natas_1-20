# Natas 1

## Objective

Retrieve the password for `natas2` from the Natas 1 page. The challenge introduces basic web reconnaissance: credentials are hidden in plain sight, but the page tries to discourage casual inspection.

---

## Vulnerability Category

**Information Disclosure**

---

## Recon Process

**Browser observations**

- The page displays a short message and disables right-click via JavaScript (`oncontextmenu="return false"`).
- Viewing the page normally reveals nothing useful at first glance.

**What I inspected**

- Opened **View Page Source** (Ctrl+U) because client-side JavaScript cannot block keyboard shortcuts or menu access.

**Hypothesis**

If the developer hid the password in the DOM, it would appear in HTML comments or hidden elements — a common beginner mistake when "securing" a page cosmetically.

```bash
curl -s -u natas1:PASSWORD http://natas1.natas.labs.overthewire.org/ | grep -i '<!--'
```

**Burp observations**

Not required for this level. A simple GET request returns the full HTML body including comments.

---

## Vulnerability Analysis

The password was embedded in an **HTML comment**. Comments are sent to every client and are visible in source view, DevTools, and any HTTP client.

**Developer mistake:** Treating "hard to click" as "hard to find." Disabling right-click is a UX annoyance, not access control.

**OWASP mapping:** **A05:2021 – Security Misconfiguration** / sensitive data exposure through improper handling of credentials in frontend markup.

---

## Step-by-Step Solution

### Browser

1. Navigate to `http://natas1.natas.labs.overthewire.org/` with credentials `natas1:<level0_password>`.
2. Use **View Page Source** (not right-click → Inspect on the body alone).
3. Search for `<!--` — the comment contains the password for the next level.

---

## Explanation

HTML comments (`<!-- ... -->`) are part of the document delivered over HTTP. Browsers may hide them visually, but they are never secret. JavaScript event handlers only affect browser UI events in that rendered session — they do not strip comments from the response or prevent `curl` from reading them.

---

## Prevention

| Bad Practice | Secure Alternative |
|--------------|-------------------|
| Store secrets in HTML comments | Keep credentials server-side only |
| Disable right-click | Implement real authentication/authorization |
| Rely on obscurity | Assume attackers read every byte of every response |

**OWASP:** Never embed credentials, API keys, or internal paths in client-delivered content. Use server-side session management and environment variables for secrets.

---

## Skills Practiced

- ✔ HTTP
- ✔ HTML source review
- ✔ cURL
- ✔ Threat modeling (client vs. server trust boundary)

---

## Real World Scenario

Pen testers regularly find API keys, internal hostnames, and staging credentials in HTML comments on production sites — especially in JavaScript bundles and error pages left from debugging. A single comment can kick off a full compromise chain.

**Example:** A React app's `index.html` contained `<!-- DB: admin:Summer2024! -->` from a developer's local test build that shipped to production.

---

## References

- [OWASP — Information Exposure Through Query Strings in URL](https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url)
- [OverTheWire Natas](https://overthewire.org/wargames/natas/)
- [MDN — HTML Comments](https://developer.mozilla.org/en-US/docs/Web/HTML/Guides/Comments)
