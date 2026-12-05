"""
Threat patterns database for CyberGuard
Contains known malicious patterns, keywords, and indicators of compromise
"""

# Known malicious URL patterns (regex)
MALICIOUS_URL_PATTERNS = {
    'phishing': [
        r'hdfc[-.]points[-.]redeem',
        r'accounts[-.]gmail[-.]security',
        r'windowsupdate[-.]center',
        r'flipkart[-.]survey[-.]rewards',
        r'amazon[-.]billing',
        r'win[-.]defend[-.]urgent'
    ],
    'malware': [
        r'\.exe$',
        r'\.dll$',
        r'\.bat$',
        r'\.ps1$',
        r'\.vbs$'
    ],
    'scam': [
        r'reward[-.]points',
        r'urgent[-.]update',
        r'security[-.]alert',
        r'account[-.]verification',
        r'gift[-.]card',
        r'free[-.]prize'
    ]
}

# Suspicious keywords in text
SUSPICIOUS_KEYWORDS = {
    'phishing': [
        'verify your account',
        'login required',
        'security alert',
        'unusual sign-in',
        'account suspended',
        'urgent action required'
    ],
    'scam': [
        'free gift card',
        'congratulations you won',
        'claim your prize',
        'limited time offer',
        'click below to claim',
        'exclusive offer'
    ],
    'malware': [
        'install this update',
        'run this file',
        'enable macros',
        'click to install',
        'security update',
        'install now'
    ]
}

# Known malicious file extensions
MALICIOUS_EXTENSIONS = [
    '.exe', '.dll', '.bat', '.ps1', '.vbs', '.js',
    '.jar', '.class', '.scr', '.pif', '.cmd', '.msi'
]

def is_suspicious_url(url: str) -> dict:
    """Check if URL matches known malicious patterns"""
    import re
    url = url.lower()
    
    for threat_type, patterns in MALICIOUS_URL_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, url, re.IGNORECASE):
                return {
                    'is_threat': True,
                    'threat_type': threat_type,
                    'confidence': 0.95,
                    'reason': f'URL matches known {threat_type} pattern: {pattern}'
                }
    
    return {'is_threat': False}

def analyze_text_content(text: str) -> dict:
    """Analyze text content for suspicious patterns"""
    text = text.lower()
    
    for threat_type, keywords in SUSPICIOUS_KEYWORDS.items():
        for keyword in keywords:
            if keyword.lower() in text:
                return {
                    'is_threat': True,
                    'threat_type': threat_type,
                    'confidence': 0.9,
                    'reason': f'Text contains {threat_type} keyword: "{keyword}"'
                }
    
    return {'is_threat': False}

def is_malicious_file(filename: str) -> dict:
    """Check if file has suspicious extension"""
    import os
    _, ext = os.path.splitext(filename.lower())
    
    if ext in MALICIOUS_EXTENSIONS:
        return {
            'is_threat': True,
            'threat_type': 'malware',
            'confidence': 0.98,
            'reason': f'File has suspicious extension: {ext}'
        }
    
    return {'is_threat': False}
