FAQS = {
    'spam': {
        'definition': "Spam refers to unwanted, irrelevant, or repetitive messages sent through electronic communication channels, especially email.",
        'prevention': [
            "Use spam filters and email security solutions",
            "Never reply to spam emails",
            "Keep your email address private",
            "Regularly update your security software",
            "Use strong, unique passwords"
        ],
        'cyberguard': "CyberGuard's spam detection system uses advanced algorithms to identify and block suspicious emails and messages."
    },
    'malware': {
        'definition': "Malware is malicious software designed to harm computer systems, steal data, or perform unauthorized actions.",
        'prevention': [
            "Install and update antivirus software",
            "Be cautious when downloading files",
            "Regularly update your operating system",
            "Use strong passwords",
            "Backup important data"
        ],
        'cyberguard': "CyberGuard uses machine learning to detect malware patterns and protect your system from various threats."
    },
    'ransomware': {
        'definition': "Ransomware is a type of malware that encrypts your files and demands payment for their release.",
        'prevention': [
            "Regularly backup your data",
            "Keep software updated",
            "Use strong security measures",
            "Be cautious with email attachments",
            "Have a recovery plan"
        ],
        'cyberguard': "CyberGuard's ransomware protection system monitors for encryption patterns and suspicious activities."
    },
    'phishing': {
        'definition': "Phishing involves fraudulent attempts to obtain sensitive information by disguising as a trustworthy entity.",
        'prevention': [
            "Verify sender's identity",
            "Look for signs of phishing",
            "Use secure websites",
            "Update security software",
            "Report suspicious emails"
        ],
        'cyberguard': "CyberGuard's phishing detection system analyzes URLs and email content for phishing patterns."
    },
    'prank': {
        'definition': "A prank is a deceptive act intended to trick or mislead someone, often for amusement.",
        'prevention': [
            "Verify information before sharing",
            "Use common sense",
            "Report suspicious activities",
            "Keep personal information private",
            "Stay informed about common scams"
        ],
        'cyberguard': "CyberGuard helps identify suspicious patterns that might indicate a prank or scam."
    },
    'clickjack': {
        'definition': "Clickjacking tricks users into clicking something different from what they think they're clicking.",
        'prevention': [
            "Use up-to-date browsers",
            "Be cautious with links",
            "Use security extensions",
            "Verify website security",
            "Report suspicious activities"
        ],
        'cyberguard': "CyberGuard's clickjacking protection monitors for suspicious click events and overlay patterns."
    },
    'clickbait': {
        'definition': "Clickbait uses sensational headlines to attract clicks, often leading to misleading content.",
        'prevention': [
            "Verify content before sharing",
            "Use reliable sources",
            "Install ad blockers",
            "Report misleading content",
            "Stay informed about common tactics"
        ],
        'cyberguard': "CyberGuard helps identify suspicious clickbait patterns and content."
    },
    'malicious': {
        'definition': "Malicious refers to anything intended to cause harm or damage to computer systems or data.",
        'prevention': [
            "Use comprehensive security software",
            "Keep systems updated",
            "Practice safe browsing habits",
            "Verify downloads",
            "Regularly backup data"
        ],
        'cyberguard': "CyberGuard provides comprehensive protection against all types of malicious threats."
    }
}

def get_faq_response(keyword):
    keyword = keyword.lower()
    if keyword in FAQS:
        faq = FAQS[keyword]
        return {
            'definition': faq['definition'],
            'prevention': faq['prevention'],
            'cyberguard': faq['cyberguard']
        }
    return None
