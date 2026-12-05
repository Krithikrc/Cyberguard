from app import app, db, FAQ

with app.app_context():
    # Add some sample FAQs
    faqs = [
        {
            'question': 'What types of threats can CyberGuard detect?',
            'answer': 'CyberGuard can detect various types of threats including phishing attempts, malware, suspicious URLs, malicious files, and potential security vulnerabilities. It analyzes text content, URLs, files, images, and QR codes for potential threats.',
            'category': 'General'
        },
        {
            'question': 'How does the threat detection work?',
            'answer': 'CyberGuard uses advanced machine learning algorithms to analyze content and detect potential threats. It looks for suspicious patterns, malicious keywords, and known threat indicators in the analyzed content.',
            'category': 'Technical'
        },
        {
            'question': 'Is my data secure?',
            'answer': 'Yes, CyberGuard takes data security seriously. All analysis is performed locally, and no sensitive data is stored unless you choose to save it in your threat history.',
            'category': 'Security'
        },
        {
            'question': 'How can I report a false positive?',
            'answer': 'If you believe a threat was incorrectly flagged, please contact our support team at support@cyberguard.com with details about the content and why you believe it was incorrectly flagged.',
            'category': 'Support'
        },
        {
            'question': 'What file types are supported?',
            'answer': 'CyberGuard supports various file types including text documents, images, PDFs, and executable files. It can analyze the content and structure of these files for potential threats.',
            'category': 'Technical'
        }
    ]

    # Add FAQs to database
    for faq in faqs:
        new_faq = FAQ(
            question=faq['question'],
            answer=faq['answer'],
            category=faq['category']
        )
        db.session.add(new_faq)
    
    db.session.commit()
    print('FAQs added successfully!')
