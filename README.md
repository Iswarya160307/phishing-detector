import re



def check\_url(url):

&#x20;   warnings = \[]

&#x20;   score = 0



&#x20;   # Check for IP address instead of domain

&#x20;   if re.search(r'http\[s]?://\\d+\\.\\d+\\.\\d+\\.\\d+', url):

&#x20;       warnings.append("Uses IP address instead of domain name")

&#x20;       score += 2



&#x20;   # Check for suspicious keywords

&#x20;   suspicious\_words = \['login', 'verify', 'secure', 'account', 'update', 'banking', 'confirm', 'password', 'free', 'winner']

&#x20;   for word in suspicious\_words:

&#x20;       if word in url.lower():

&#x20;           warnings.append(f"Contains suspicious keyword: '{word}'")

&#x20;           score += 1



&#x20;   # Check for too many subdomains

&#x20;   domain = url.split('/')\[2] if '//' in url else url

&#x20;   if domain.count('.') > 3:

&#x20;       warnings.append("Too many subdomains - suspicious")

&#x20;       score += 1



&#x20;   # Check for URL shorteners

&#x20;   shorteners = \['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']

&#x20;   for shortener in shorteners:

&#x20;       if shortener in url:

&#x20;           warnings.append(f"Uses URL shortener: {shortener}")

&#x20;           score += 1



&#x20;   # Check for HTTPS

&#x20;   if not url.startswith('https'):

&#x20;       warnings.append("Does not use HTTPS - not secure")

&#x20;       score += 1



&#x20;   # Check for special characters

&#x20;   if url.count('-') > 3:

&#x20;       warnings.append("Too many hyphens in URL - suspicious")

&#x20;       score += 1



&#x20;   # Result

&#x20;   if score == 0:

&#x20;       result = "SAFE"

&#x20;   elif score <= 2:

&#x20;       result = "SUSPICIOUS"

&#x20;   else:

&#x20;       result = "DANGEROUS"



&#x20;   return result, score, warnings



if \_\_name\_\_ == "\_\_main\_\_":

&#x20;   print("URL Phishing Detector")

&#x20;   print("-" \* 30)

&#x20;   url = input("Enter URL to check: ")

&#x20;   result, score, warnings = check\_url(url)



&#x20;   print(f"\\nResult: {result} (Risk Score: {score})")

&#x20;   if warnings:

&#x20;       print("\\nWarnings:")

&#x20;       for w in warnings:

&#x20;           print(f"  - {w}")

&#x20;   else:

&#x20;       print("No suspicious patterns detected.")

