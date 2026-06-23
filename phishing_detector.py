import re

def check_url(url):
    warnings = []
    score = 0

    # Check for IP address instead of domain
    if re.search(r'http[s]?://\d+\.\d+\.\d+\.\d+', url):
        warnings.append("Uses IP address instead of domain name")
        score += 2

    # Check for suspicious keywords
    suspicious_words = ['login', 'verify', 'secure', 'account', 'update', 'banking', 'confirm', 'password', 'free', 'winner']
    for word in suspicious_words:
        if word in url.lower():
            warnings.append(f"Contains suspicious keyword: '{word}'")
            score += 1

    # Check for too many subdomains
    domain = url.split('/')[2] if '//' in url else url
    if domain.count('.') > 3:
        warnings.append("Too many subdomains - suspicious")
        score += 1

    # Check for URL shorteners
    shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']
    for shortener in shorteners:
        if shortener in url:
            warnings.append(f"Uses URL shortener: {shortener}")
            score += 1

    # Check for HTTPS
    if not url.startswith('https'):
        warnings.append("Does not use HTTPS - not secure")
        score += 1

    # Check for special characters
    if url.count('-') > 3:
        warnings.append("Too many hyphens in URL - suspicious")
        score += 1

    # Result
    if score == 0:
        result = "SAFE"
    elif score <= 2:
        result = "SUSPICIOUS"
    else:
        result = "DANGEROUS"

    return result, score, warnings

if __name__ == "__main__":
    print("URL Phishing Detector")
    print("-" * 30)
    url = input("Enter URL to check: ")
    result, score, warnings = check_url(url)

    print(f"\nResult: {result} (Risk Score: {score})")
    if warnings:
        print("\nWarnings:")
        for w in warnings:
            print(f"  - {w}")
    else:
        print("No suspicious patterns detected.")