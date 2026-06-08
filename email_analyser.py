import re

URGENCY_WORDS = [
    'urgent','immediately','account suspended','verify now',
    'action required','24 hours','limited time',
    'your account will be','click here to confirm','update your information'
]
THREAT_WORDS = [
    'suspended','terminated','locked','unauthorised access',
    'security alert','we detected','unusual activity','unauthorized'
]
LURE_WORDS = [
    'winner','congratulations','you have been selected',
    'prize','lottery','claim your reward','free gift','you won'
]
CREDENTIAL_WORDS = [
    'enter your password','verify your identity','confirm your details',
    'provide your account','bank details','credit card','social security'
]

def extract_email_features(text: str) -> tuple:
    text_lower = text.lower()
    urls = re.findall(r'https?://\S+', text)
    features = {
        'length':            len(text),
        'urgency_count':     sum(1 for w in URGENCY_WORDS if w in text_lower),
        'threat_count':      sum(1 for w in THREAT_WORDS if w in text_lower),
        'lure_count':        sum(1 for w in LURE_WORDS if w in text_lower),
        'credential_count':  sum(1 for w in CREDENTIAL_WORDS if w in text_lower),
        'url_count':         len(urls),
        'has_html_tags':     int(bool(re.search(r'<[a-z]+', text_lower))),
        'exclamation_count': text.count('!'),
        'caps_ratio':        sum(1 for c in text if c.isupper()) / max(len(text), 1),
    }
    return features, urls

def calculate_email_risk(features: dict) -> float:
    score  = 0.0
    score += features['urgency_count']    * 0.15
    score += features['threat_count']     * 0.15
    score += features['lure_count']       * 0.20
    score += features['credential_count'] * 0.20
    score += min(features['url_count'] * 0.05, 0.15)
    score += features['exclamation_count'] * 0.02
    if features['caps_ratio'] > 0.3:
        score += 0.10
    return round(min(score, 1.0), 4)

def get_email_reasons(features: dict) -> list:
    reasons = []
    if features['urgency_count'] > 0:
        reasons.append(f"{features['urgency_count']} urgency phrase(s) pressuring immediate action")
    if features['threat_count'] > 0:
        reasons.append(f"{features['threat_count']} threat phrase(s) about account suspension")
    if features['lure_count'] > 0:
        reasons.append('Prize/reward lure language — common phishing bait')
    if features['credential_count'] > 0:
        reasons.append('Asks for passwords or account details — legitimate services never do this via email')
    if features['caps_ratio'] > 0.3:
        reasons.append('Excessive use of CAPS — social engineering technique to create panic')
    if features['url_count'] > 2:
        reasons.append(f"{features['url_count']} URLs found — unusually many for a legitimate email")
    if features['exclamation_count'] > 3:
        reasons.append(f"{features['exclamation_count']} exclamation marks — manufactured urgency")
    return reasons if reasons else ['No specific red flags detected in email content']

def analyse_email(text: str) -> dict:
    features, urls = extract_email_features(text)
    risk_score     = calculate_email_risk(features)
    verdict = ('Phishing'   if risk_score >= 0.65 else
               'Suspicious' if risk_score >= 0.35 else 'Safe')
    return {
        'risk_score':   risk_score,
        'risk_percent': round(risk_score * 100, 1),
        'verdict':      verdict,
        'reasons':      get_email_reasons(features),
        'urls_found':   urls,
        'features':     features
    }