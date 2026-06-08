import requests
import base64
import os
from dotenv import load_dotenv

load_dotenv()
VT_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')
VT_BASE    = 'https://www.virustotal.com/api/v3'

def check_url_virustotal(url: str) -> dict:
    if not VT_API_KEY:
        return {'available': False, 'error': 'API key not configured'}

    headers = {'x-apikey': VT_API_KEY}
    url_id  = base64.urlsafe_b64encode(url.encode()).decode().strip('=')

    try:
        resp = requests.get(f'{VT_BASE}/urls/{url_id}', headers=headers, timeout=10)

        if resp.status_code == 404:
            requests.post(f'{VT_BASE}/urls', headers=headers,
                          data={'url': url}, timeout=10)
            return {
                'available': False,
                'status':    'submitted',
                'message':   'URL submitted to VirusTotal for scanning'
            }

        if resp.status_code != 200:
            return {'available': False, 'error': f'VT API error {resp.status_code}'}

        data      = resp.json()
        stats     = data['data']['attributes']['last_analysis_stats']
        malicious = stats.get('malicious', 0)
        suspicious= stats.get('suspicious', 0)
        total     = sum(stats.values())

        return {
            'available':  True,
            'malicious':  malicious,
            'suspicious': suspicious,
            'harmless':   stats.get('harmless', 0),
            'total': total,
            'summary':    f"{malicious} of {total} engines flagged this URL",
            'vt_verdict': ('Malicious'  if malicious > 2 else
                           'Suspicious' if malicious > 0 or suspicious > 1 else
                           'Clean')
        }

    except requests.exceptions.Timeout:
        return {'available': False, 'error': 'VirusTotal request timed out'}
    except Exception as e:
        return {'available': False, 'error': str(e)}