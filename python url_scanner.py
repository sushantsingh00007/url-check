from flask import Flask, request, render_template_string
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
import tldextract

app = Flask(__name__)

SUSPICIOUS_TLDS = {"tk", "top", "xyz", "gq", "cf", "ml", "click", "work", "zip", "review", "country"}
SCAM_KEYWORDS = [
    "verify your account", "update your account", "suspend your account",
    "we have locked your account", "congratulations you have won", "you have won",
    "urgent action required", "act now", "limited time offer", "click here to claim",
    "password reset", "confirm your identity", "bank account", "credit card",
    "login to continue", "security alert",
]
PHISHING_WORDS = ["login", "secure", "bank", "update", "confirm", "verify", "account", "paypal"]


def is_ip(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def fetch_text(url: str, timeout: int = 5) -> str:
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": "URL-Scanner"}, verify=True)
        if r.status_code != 200:
            return ""
        soup = BeautifulSoup(r.text, "html.parser")
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        return soup.get_text(" ", strip=True)[:20000]
    except Exception:
        return ""


def analyze(url: str):
    if not (url.startswith("http://") or url.startswith("https://")):
        url = "http://" + url

    parsed = urlparse(url)
    ext = tldextract.extract(url)
    tld = ext.suffix.lower() if ext.suffix else None
    netloc = parsed.netloc or ".".join(p for p in [ext.domain, ext.suffix] if p)
    host_only = netloc.split(":")[0]

    length = len(url)
    uses_https = parsed.scheme == "https"
    num_dots = url.count(".")
    susp_chars = sum(url.count(c) for c in ['@', '-', '%', '=', '?', '&'])

    score = 0
    reasons = []

    # HTTPS
    if not uses_https:
        score += 10
        reasons.append("URL uses HTTP instead of HTTPS.")

    # IP in host
    has_ip = is_ip(host_only)
    if has_ip:
        score += 25
        reasons.append("URL uses raw IP address instead of domain name.")

    # Length
    if length > 75:
        score += 15
        reasons.append("URL is very long (possible obfuscation).")
    elif length > 50:
        score += 8
        reasons.append("URL is long (may be suspicious).")

    # Suspicious chars
    if susp_chars >= 5:
        score += 15
        reasons.append("URL contains many special characters.")
    elif susp_chars >= 2:
        score += 7
        reasons.append("URL contains some special characters.")

    # Dots
    if num_dots > 5:
        score += 10
        reasons.append("URL has many dots (possible nested subdomains).")

    # TLD
    suspicious_tld = tld in SUSPICIOUS_TLDS if tld else False
    if suspicious_tld:
        score += 20
        reasons.append(f"TLD '.{tld}' is often used for spam/phishing.")

    # Phishing words in URL
    lowered_url = url.lower()
    phish_hits = sorted({w for w in PHISHING_WORDS if w in lowered_url})
    if phish_hits:
        score += 10
        reasons.append("URL contains sensitive words: " + ", ".join(phish_hits))

    # Page text analysis
    text = fetch_text(url)
    scam_hits = []
    text_score = 0
    if text:
        low_text = text.lower()
        scam_hits = sorted({p for p in SCAM_KEYWORDS if p in low_text})
        if scam_hits:
            text_score = min(30, 5 * len(scam_hits))
            score += text_score
            reasons.append("Page contains scam-like phrases: " + ", ".join(scam_hits))

    # Classification
    if score >= 60:
        label = "Likely Malicious"
    elif score >= 30:
        label = "Suspicious"
    else:
        label = "Probably Safe"
    if not reasons and label == "Probably Safe":
        reasons.append("No strong phishing or scam indicators detected.")

    return {
        "url": url,
        "score": score,
        "label": label,
        "reasons": reasons,
        "length": length,
        "uses_https": uses_https,
        "has_ip": has_ip,
        "tld": tld or "Unknown",
        "num_dots": num_dots,
        "suspicious_chars": susp_chars,
        "scam_hits": scam_hits,
    }


TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Malicious URL & Scam Detector</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    body{font-family:system-ui;background:#0f172a;color:#e5e7eb;margin:0}
    .nav{padding:1rem 2rem;background:#020617;border-bottom:1px solid #1f2937}
    .container{max-width:800px;margin:2rem auto;padding:1.5rem;background:#020617;
               border-radius:1rem;border:1px solid #1f2937;box-shadow:0 10px 40px rgba(15,23,42,.8)}
    input[type=text]{width:100%;padding:.6rem .8rem;border-radius:.5rem;border:1px solid #4b5563;
                     background:#020617;color:#e5e7eb}
    .btn{background:#16a34a;color:#fff;padding:.6rem 1.2rem;border-radius:.5rem;border:none;
         cursor:pointer;font-weight:500;margin-top:.8rem}
    .btn:hover{background:#22c55e}
    .badge{padding:.2rem .7rem;border-radius:999px;font-size:.75rem;font-weight:600;display:inline-block}
    .safe{background:rgba(22,163,74,.15);color:#4ade80;border:1px solid rgba(74,222,128,.4)}
    .sus{background:rgba(234,179,8,.12);color:#facc15;border:1px solid rgba(250,204,21,.5)}
    .bad{background:rgba(239,68,68,.15);color:#f97373;border:1px solid rgba(248,113,113,.5)}
    .error{background:rgba(239,68,68,.1);border:1px solid rgba(248,113,113,.4);padding:.8rem 1rem;
           border-radius:.75rem;margin-bottom:1rem;color:#fecaca}
    ul{padding-left:1.2rem}
    .foot{max-width:800px;margin:0 auto 2rem;padding:0 1.5rem;color:#6b7280;font-size:.8rem}
  </style>
</head>
<body>
<div class="nav"><strong>🔍 Malicious URL & Scam Detector</strong></div>
<div class="container">
  <h2>Check a URL</h2>
  <p>Paste a link and see if it looks <strong>safe, suspicious or malicious</strong>.</p>

  {% if error %}<div class="error">{{ error }}</div>{% endif %}

  <form method="POST">
    <label for="url">Website URL</label><br>
    <input id="url" name="url" type="text" placeholder="https://example.com/login" required>
    <button class="btn" type="submit">Analyze URL</button>
  </form>

  {% if r %}
    <hr style="border-color:#1f2937;margin:1.5rem 0;">
    <h3 style="word-break:break-all;">{{ r.url }}</h3>
    {% if r.label == "Probably Safe" %}
      <span class="badge safe">{{ r.label }}</span>
    {% elif r.label == "Suspicious" %}
      <span class="badge sus">{{ r.label }}</span>
    {% else %}
      <span class="badge bad">{{ r.label }}</span>
    {% endif %}
    <p style="color:#9ca3af;margin-top:.4rem;">Risk Score: <strong>{{ r.score }}/100</strong></p>

    <h4>Why this result?</h4>
    <ul>
      {% for reason in r.reasons %}
        <li>{{ reason }}</li>
      {% endfor %}
    </ul>

    <div style="display:flex;flex-wrap:wrap;gap:1.5rem;margin-top:1rem;">
      <div style="flex:1;min-width:220px;">
        <h4>URL Properties</h4>
        <ul>
          <li>Length: {{ r.length }} characters</li>
          <li>Uses HTTPS: {{ "Yes" if r.uses_https else "No" }}</li>
          <li>Has IP instead of domain: {{ "Yes" if r.has_ip else "No" }}</li>
          <li>TLD: {{ r.tld }}</li>
          <li>Dots in URL: {{ r.num_dots }}</li>
          <li>Suspicious character count: {{ r.suspicious_chars }}</li>
        </ul>
      </div>
      <div style="flex:1;min-width:220px;">
        <h4>Scam Text Indicators</h4>
        {% if r.scam_hits %}
          <p>Found phrases:</p>
          <ul>
            {% for kw in r.scam_hits %}
              <li>"{{ kw }}"</li>
            {% endfor %}
          </ul>
        {% else %}
          <p style="color:#9ca3af;">No scammy phrases detected (or page not reachable).</p>
        {% endif %}
      </div>
    </div>
  {% endif %}
</div>
<div class="foot">
  This is an educational cyber security project. Do not rely on it as a full replacement for professional tools.
</div>
</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def index():
    error = None
    r = None
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if not url:
            error = "Please enter a URL."
        else:
            try:
                r = analyze(url)
            except Exception as e:
                error = f"Error while analyzing URL: {e}"
    return render_template_string(TEMPLATE, r=r, error=error)


if __name__ == "__main__":
    app.run(debug=True)
