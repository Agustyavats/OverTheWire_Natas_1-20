# Natas 5

## Objective

Bypass the "You are not logged in" message and retrieve the password for `natas6`.

---

## Vulnerability Category

**Authentication Bypass** — client-controlled login state parameter

---

## Recon Process

**Browser observations**

- Page displays: *"You are not logged in as natas6"*.
- No login form visible on the surface.

**What I inspected**

- Viewed page source — PHP source code is exposed (OverTheWire feature at this stage).
- Identified a conditional checking a **`loggedin`** parameter.

**Source code analysis (simplified)**

```php
if (isset($_REQUEST['loggedin']) && $_REQUEST['loggedin'] == 1) {
    // show password
} else {
    echo "You are not logged in";
}
```

**Hypothesis**

Authentication state is determined by a user-supplied GET/POST flag, not a server-side session.

---

## Vulnerability Analysis

The application trusts **`loggedin=1`** from the client to mean "authenticated." There is no session token, cookie validation, or credential check tied to this flag.

**Developer mistake:** Confusing UI state with security state. A boolean parameter is not authentication.

**OWASP mapping:** **A07:2021 – Identification and Authentication Failures**

---

## Step-by-Step Solution

### Browser

Append the query parameter:

```
http://natas5.natas.labs.overthewire.org/?loggedin=1
```

Authenticate with HTTP Basic Auth as usual (`natas5:password`).


### Burp Suite

1. Capture the base GET request.
2. Add `?loggedin=1` to the URL in Repeater.
3. Observe the password in the response body.

---

## Explanation

`$_REQUEST` merges GET, POST, and cookie parameters. Setting `loggedin=1` satisfies the loose equality check (`== 1`), flipping the branch that reveals the secret. Real authentication requires verifying identity server-side — typically after validating username/password and issuing an unpredictable session ID stored on the server.

---

## Prevention

```php
// Insecure
if ($_GET['loggedin'] == 1) { grant_access(); }

// Secure pattern
session_start();
if (isset($_SESSION['user_id']) && verify_session($_SESSION)) {
    grant_access();
}
```

- Issue session cookies with `HttpOnly`, `Secure`, `SameSite`.
- Never expose authorization booleans in URLs.
- Regenerate session ID on login.

---

## Skills Practiced

- ✔ HTTP parameters (GET/POST)
- ✔ PHP source review
- ✔ Authentication logic testing
- ✔ Burp Suite

---

## Real World Scenario

Mobile apps and SPAs sometimes pass `?isAdmin=true` or JSON fields like `"role":"admin"` without server verification. Modifying these values in Burp is a standard test case during auth assessments.

**Example:** An e-commerce API accepted `"authenticated": true` in the JSON body instead of validating the JWT — allowing order history access for any user ID.

---

## References

- [OWASP — Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OverTheWire Natas](https://overthewire.org/wargames/natas/)
- [PortSwigger — Authentication vulnerabilities](https://portswigger.net/web-security/authentication)
