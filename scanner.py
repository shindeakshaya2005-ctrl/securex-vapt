import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse

SECURITY_HEADERS = {
    "Strict-Transport-Security": ("Medium", 5.3, "Enforces HTTPS and helps prevent downgrade attacks.", "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "Content-Security-Policy": ("High", 7.5, "Helps mitigate XSS and data injection attacks.", "Define a strict Content-Security-Policy header restricting script and resource sources."),
    "X-Frame-Options": ("Medium", 5.0, "Helps protect against clickjacking attacks.", "Add header: X-Frame-Options: DENY (or SAMEORIGIN)."),
    "X-Content-Type-Options": ("Low", 3.1, "Prevents browsers from MIME-sniffing responses.", "Add header: X-Content-Type-Options: nosniff"),
    "Referrer-Policy": ("Low", 3.1, "Controls how much referrer information is sent with requests.", "Add header: Referrer-Policy: strict-origin-when-cross-origin"),
}

CSRF_TOKEN_NAMES = ("csrf", "xsrf", "token", "authenticity_token", "__requestverificationtoken")


def run_passive_scan(target_url: str) -> list[dict]:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    findings = []

    try:
        response = requests.get(target_url, timeout=10, allow_redirects=True, verify=True)
    except requests.exceptions.SSLError as e:
        findings.append({
            "category": "TLS / HTTPS",
            "title": "SSL/TLS Certificate Validation Failed",
            "severity": "High",
            "cvss": 7.5,
            "evidence": str(e),
            "remediation": "Install a valid, non-expired TLS certificate issued by a trusted Certificate Authority.",
        })
        return findings
    except requests.RequestException as e:
        findings.append({
            "category": "Connection",
            "title": "Unable to Reach Target",
            "severity": "Info",
            "cvss": 0.0,
            "evidence": str(e),
            "remediation": "Verify that the URL is correct, reachable, and online.",
        })
        return findings

    final_url = response.url
    parsed = urlparse(final_url)

    # 1. HTTPS Check
    if parsed.scheme != "https":
        findings.append({
            "category": "TLS / HTTPS",
            "title": "Site Not Using HTTPS",
            "severity": "High",
            "cvss": 7.4,
            "evidence": f"Final URL uses HTTP: {final_url}",
            "remediation": "Enable HTTPS with a valid TLS certificate and redirect all HTTP traffic to HTTPS.",
        })

    # 2. Missing Security Headers
    header_keys = {k.lower() for k in response.headers.keys()}
    for header, (severity, cvss, desc, fix) in SECURITY_HEADERS.items():
        if header.lower() not in header_keys:
            findings.append({
                "category": "Security Header",
                "title": f"Missing {header}",
                "severity": severity,
                "cvss": cvss,
                "evidence": f"Header '{header}' was not returned by {final_url}. {desc}",
                "remediation": fix,
            })

    # 3. Server Information Leakage
    for info_header in ("Server", "X-Powered-By"):
        if info_header in response.headers:
            findings.append({
                "category": "Information Disclosure",
                "title": f"Exposed {info_header} Header",
                "severity": "Low",
                "cvss": 3.1,
                "evidence": f"{info_header}: {response.headers[info_header]}",
                "remediation": f"Suppress or mask the '{info_header}' header in your web server configuration.",
            })

    # 4. Insecure Cookie Attributes
    set_cookies = response.raw.headers.getlist("Set-Cookie") if hasattr(response.raw.headers, "getlist") else []
    if not set_cookies and "Set-Cookie" in response.headers:
        set_cookies = [response.headers["Set-Cookie"]]

    for cookie_str in set_cookies:
        lower = cookie_str.lower()
        name = cookie_str.split("=", 1)[0].strip()
        for attr, sev, score in (("httponly", "Medium", 5.0), ("secure", "Medium", 5.0), ("samesite", "Low", 3.5)):
            if attr not in lower:
                findings.append({
                    "category": "Cookie Security",
                    "title": f"Cookie '{name}' Missing {attr.capitalize()} Attribute",
                    "severity": sev,
                    "cvss": score,
                    "evidence": cookie_str,
                    "remediation": f"Add the '{attr}' attribute to the '{name}' cookie.",
                })

    # 5. Basic CSRF Token Indicator in Forms
    content_type = response.headers.get("Content-Type", "")
    if "text/html" in content_type.lower():
        soup = BeautifulSoup(response.text, "html.parser")
        forms = soup.find_all("form")
        for idx, form in enumerate(forms, start=1):
            method = (form.get("method") or "GET").upper()
            if method == "POST":
                hidden_inputs = form.find_all("input", {"type": "hidden"})
                has_csrf = any(
                    any(k in (inp.get("name") or "").lower() for k in CSRF_TOKEN_NAMES)
                    for inp in hidden_inputs
                )
                if not has_csrf:
                    action = form.get("action") or "(current page)"
                    findings.append({
                        "category": "CSRF Indicator",
                        "title": f"POST Form #{idx} May Be Missing a CSRF Token",
                        "severity": "Medium",
                        "cvss": 6.5,
                        "evidence": f"<form method='POST' action='{action}'> has no obvious hidden CSRF token input.",
                        "remediation": "Include a unique, unpredictable anti-CSRF token in state-changing POST forms and validate it server-side.",
                    })

    return findings


if __name__ == "__main__":
    url = input("Enter URL to check (e.g., https://example.com): ").strip()
    results = run_passive_scan(url)
    for r in results:
        print(f"[{r['severity']}] {r['title']} (CVSS {r['cvss']})")