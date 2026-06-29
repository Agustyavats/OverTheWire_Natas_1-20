# OverTheWire Natas Writeups (Levels 1–20)

## Overview

This repository contains my writeups for **OverTheWire Natas Levels 1–20**, documenting the techniques, vulnerabilities, and security concepts encountered while completing the web security wargame.

The objective of these writeups is to demonstrate practical experience with web application security, HTTP protocol analysis, PHP source code review, and common web exploitation techniques. Each writeup focuses on understanding the vulnerability, the exploitation process, and the security principles behind the challenge.

---

## Objectives

* Develop practical web application penetration testing skills.
* Understand common web vulnerabilities through hands-on challenges.
* Learn how insecure coding practices lead to exploitable vulnerabilities.
* Improve proficiency with HTTP requests, Burp Suite, and browser developer tools.
* Build a structured cybersecurity learning portfolio.

---

## Skills Demonstrated

* HTML and Source Code Analysis
* Directory Enumeration
* robots.txt Analysis
* HTTP Header Manipulation
* Cookie Manipulation
* PHP Source Code Review
* Local File Inclusion (LFI)
* Command Injection
* SQL Injection
* Blind SQL Injection
* Session Management
* Input Validation Analysis
* Web Application Reconnaissance

---

## Tools Used

* Burp Suite Community Edition
* Google Chrome
* Browser Developer Tools

---

## Repository Structure

```text
.
├── README.md
├── levels/
│   ├── level01.md
│   ├── level02.md
│   ├── level03.md
│   ├── ...
│   └── level20.md
└── assets/
```

---

## Challenge Summary

| Level    | Primary Concept                   |
| -------- | --------------------------------- |
| Natas 1  | HTML Source Inspection            |
| Natas 2  | Hidden Files and Directories      |
| Natas 3  | robots.txt Information Disclosure |
| Natas 4  | Referer Header Manipulation       |
| Natas 5  | Cookie-Based Authorization        |
| Natas 6  | Source Code Disclosure            |
| Natas 7  | Local File Inclusion              |
| Natas 8  | Reversing Encoded Data            |
| Natas 9  | OS Command Injection              |
| Natas 10 | Command Injection Filter Bypass   |
| Natas 11 | Insecure Cookie Encryption        |
| Natas 12 | Unrestricted File Upload          |
| Natas 13 | File Upload Filter Bypass         |
| Natas 14 | SQL Injection                     |
| Natas 15 | Blind SQL Injection               |
| Natas 16 | Blind Command Injection           |
| Natas 17 | Time-Based Blind SQL Injection    |
| Natas 18 | Weak Session Management           |
| Natas 19 | Predictable Session IDs           |
| Natas 20 | Session Manipulation              |

---

## What Each Writeup Contains

Each level follows a consistent structure to document both the exploitation process and the underlying security concepts.

* Challenge Objective
* Initial Reconnaissance
* Vulnerability Analysis
* Exploitation Process
* Technical Explanation
* Mitigation
* Key Takeaways
* References

---

## Topics Covered

### Information Disclosure

* HTML Source Inspection
* Hidden Files and Directories
* robots.txt Enumeration
* Source Code Disclosure

### Authentication and Authorization

* Referer Header Manipulation
* Cookie-Based Authorization
* Session Management Weaknesses
* Access Control Bypass

### Injection Vulnerabilities

* Command Injection
* Blind Command Injection
* SQL Injection
* Blind SQL Injection
* Time-Based Blind SQL Injection

### File Handling

* Local File Inclusion
* File Upload Vulnerabilities
* File Upload Filter Bypass

---

## OWASP Top 10 Mapping

| OWASP Category                             | Relevant Levels       |
| ------------------------------------------ | --------------------- |
| Broken Access Control                      | 2, 4, 5, 18, 19, 20   |
| Cryptographic Failures                     | 8, 11                 |
| Injection                                  | 9, 10, 14, 15, 16, 17 |
| Security Misconfiguration                  | 2, 3, 6, 7            |
| Identification and Authentication Failures | 18, 19, 20            |

---

## Learning Outcomes

By completing Natas Levels 1–20, I gained practical experience with:

* Web application reconnaissance
* HTTP request and response analysis
* Browser-based security testing
* Burp Suite interception and request manipulation
* PHP source code review
* Linux command-line techniques
* Web vulnerability identification and exploitation
* Secure coding principles and defensive practices

---

## References

* OverTheWire Natas
* OWASP Top 10
* OWASP Web Security Testing Guide (WSTG)
* PortSwigger Web Security Academy
* PHP Documentation

---

## Disclaimer

These writeups are intended solely for educational purposes. All techniques described were performed against the intentionally vulnerable OverTheWire Natas platform in a controlled environment. The information contained in this repository should only be used in authorized environments.
