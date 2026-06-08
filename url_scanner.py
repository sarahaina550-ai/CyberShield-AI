import re
import os
import pickle
import tldextract
from urllib.parse import urlparse

MODEL_PATH = os.path.join(os.path.dirname(__file__), 'ml_model', 'phishing_model.pkl')
_model = None

def load_model():
    global _model
    if _model is None:
        if os.path.exists(MODEL_PATH):
            with open(MODEL_PATH, 'rb') as f:
                _model = pickle.load(f)
    return _model

def extract_features(url: str) -> dict:
    parsed = urlparse(url)
    ext    = tldextract.extract(url)
    domain = ext.domain + '.' + ext.suffix

    return {
        'url_length':         len(url),
        'domain_length':      len(domain),
        'path_length':        len(parsed.path),
        'num_dots':           url.count('.'),
        'num_hyphens':        url.count('-'),
        'num_at':             url.count('@'),
        'num_slashes':        url.count('/'),
        'num_digits':         sum(c.isdigit() for c in url),
        'num_params':         url.count('?') + url.count('&'),
        'has_https':          int(parsed.scheme == 'https'),
        'has_ip_address':     int(bool(re.match(r'\d+\.\d+\.\d+\.\d+', parsed.netloc))),
        'has_shortener':      int(any(s in url for s in [
                                'bit.ly','tinyurl','goo.gl','t.co','ow.ly'])),
        'has_suspicious_tld': int(ext.suffix in [
                                'tk','ml','ga','cf','gq','xyz','top','click']),
        'has_at_symbol':      int('@' in url),
        'subdomain_count':    len(ext.subdomain.split('.')) if ext.subdomain else 0,
    }

def features_to_list(features: dict) -> list:
    keys = ['url_length','domain_length','path_length','num_dots','num_hyphens',
            'num_at','num_slashes','num_digits','num_params','has_https',
            'has_ip_address','has_shortener','has_suspicious_tld',
            'has_at_symbol','subdomain_count']
    return [features[k] for k in keys]

def get_verdict(score: float) -> str:
    if score >= 0.75: return 'Phishing'
    if score >= 0.45: return 'Suspicious'
    return 'Safe'

def get_risk_reasons(features: dict) -> list:
    reasons = []
    if features['has_ip_address']:
        reasons.append('URL uses an IP address instead of a domain name')
    if features['has_suspicious_tld']:
        reasons.append('Uses a suspicious top-level domain (e.g. .tk, .xyz, .top)')
    if features['has_shortener']:
        reasons.append('Uses a URL shortener to hide the real destination')
    if features['url_length'] > 75:
        reasons.append(f"Unusually long URL ({features['url_length']} characters)")
    if features['num_at']:
        reasons.append('Contains @ symbol — browser ignores everything before it')
    if not features['has_https']:
        reasons.append('No HTTPS — connection is not encrypted')
    if features['num_hyphens'] > 3:
        reasons.append(f"Many hyphens ({features['num_hyphens']}) — common brand impersonation pattern")
    if features['subdomain_count'] > 2:
        reasons.append(f"Excessive subdomains ({features['subdomain_count']}) — phishing technique")
    return reasons if reasons else ['No specific red flags detected in URL structure']

def scan_url(url: str) -> dict:
    features  = extract_features(url)
    feat_list = features_to_list(features)
    model     = load_model()

    if model:
        prob = model.predict_proba([feat_list])[0][1]
    else:
        # Fallback rule-based score if model not trained yet
        score = 0.0
        if features['has_ip_address']:     score += 0.30
        if features['has_suspicious_tld']: score += 0.25
        if features['has_shortener']:      score += 0.20
        if not features['has_https']:      score += 0.15
        if features['num_at']:             score += 0.20
        if features['url_length'] > 75:    score += 0.10
        prob = min(score, 1.0)

    verdict = get_verdict(prob)
    reasons = get_risk_reasons(features)

    if (verdict == 'Phishing' or verdict == 'Suspicious') and not reasons:
        reasons.append("Suspicious patterns detected by AI Machine Learning model.")

    return {
        'url': url,
        'risk_score': round(prob, 4),
        'risk_percent': round(prob * 100, 1),
        'verdict': verdict,
        'reasons': reasons,
        'features': features
    }