'''from urllib.parse import urlparse
def analyze_url(url):
    parsed= urlparse(url)
    result={
        'protocol': parsed.scheme,
        'domain':parsed.hostname,
        'path':parsed.path,
        'query':parsed.query,
    }
    return result


if __name__ == '__main__':
    test_url = "https://example.com/search?q=python"
    print(analyze_url(test_url))'''


import re
import ipaddress
from urllib.parse import urlsplit, parse_qs


# Common URL characteristics worth examining
SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "password",
    "secure",
    "update"
]

# Commonly used URL shorteners
URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "shorturl.at"
]


def analyze_url(url):

    # 1. Basic input validation
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Please provide a valid URL.")

    url = url.strip()

    if len(url) > 4096:
        raise ValueError("URL exceeds the maximum permitted length.")

    if re.search(r"[\x00-\x20\x7f]", url):
        raise ValueError("URL contains whitespace or control characters.")

    # 2. Parse URL
    try:
        parsed = urlsplit(url)
    except ValueError as error:
        raise ValueError(f"Unable to parse URL: {error}")

    # 3. Validate scheme and hostname
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("URL must contain a valid hostname.")

    try:
        hostname = parsed.hostname.lower()
        port = parsed.port
    except ValueError:
        raise ValueError("URL contains an invalid port.")

    # 4. Extract URL components
    protocol = parsed.scheme.lower()
    domain = hostname
    path = parsed.path or "/"
    query = parse_qs(parsed.query)
    fragment = parsed.fragment

    # 5. Initialise suspicious indicators
    indicators = []

    # Check whether HTTPS is being used
    if protocol != "https":
        indicators.append("URL does not use HTTPS.")

    # Check for embedded credentials
    if parsed.username is not None or parsed.password is not None:
        indicators.append("URL contains embedded credentials.")

    # Check whether hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
        indicators.append("URL uses an IP address instead of a domain name.")

    except ValueError:
        is_ip_address = False

    # Check for Punycode
    if "xn--" in hostname:
        indicators.append("Hostname contains Punycode.")

    # Check for URL shorteners
    if hostname in URL_SHORTENERS:
        indicators.append("URL uses a recognised shortening service.")

    # Check for unusually long URLs
    if len(url) > 2000:
        indicators.append("URL is unusually long.")

    # Check for suspicious keywords in the URL
    keyword_matches = [
        word for word in SUSPICIOUS_KEYWORDS
        if word in url.lower()
    ]

    if keyword_matches:
        indicators.append(
            "URL contains potentially sensitive keywords: "
            + ", ".join(keyword_matches)
        )

    # Check for multiple subdomains
    if not is_ip_address and len(hostname.split(".")) > 3:
        indicators.append("URL contains multiple subdomains.")

    # 6. Determine indicative risk level
    indicator_count = len(indicators)

    if indicator_count == 0:
        risk_level = "Low"

    elif indicator_count <= 2:
        risk_level = "Moderate"

    else:
        risk_level = "High"

    # 7. Return structured analysis
    result = {
        "original_url": url,
        "protocol": protocol,
        "domain": domain,
        "port": port,
        "path": path,
        "query": query,
        "fragment": fragment,
        "is_ip_address": is_ip_address,
        "indicators": indicators,
        "indicator_count": indicator_count,
        "risk_level": risk_level
    }

    return result


# Run standalone tests
if __name__ == "__main__":

    test_url = "https://example.com/search?q=python"

    try:
        analysis = analyze_url(test_url)

        for key, value in analysis.items():
            print(f"{key}: {value}")

    except ValueError as error:
        print("Analysis Error:", error)

