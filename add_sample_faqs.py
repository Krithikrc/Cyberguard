from app import db, FAQ

def add_sample_faqs():
    # Add sample FAQs
    sample_faqs = [
        {
            'question': 'How does the threat detection work?',
            'answer': 'Our system uses advanced machine learning models to analyze text, URLs, images, and files for potential threats. It checks for suspicious patterns, malicious content, and known threat indicators.',
            'category': 'Basics'
        },
        {
            'question': 'What types of threats can be detected?',
            'answer': 'We can detect various types of threats including phishing attempts, malware, ransomware, suspicious URLs, and malicious files.',
            'category': 'Threat Types'
        },
        {
            'question': 'How accurate is the threat detection?',
            'answer': 'Our system uses state-of-the-art machine learning models that have been trained on large datasets. The accuracy varies depending on the type of threat but generally exceeds 95% for common threats.',
            'category': 'Performance'
        },
        {
            'question': 'Can I analyze multiple inputs at once?',
            'answer': 'Yes, you can analyze multiple inputs simultaneously. Just provide the different types of content (text, URL, image, file) and our system will analyze them together.',
            'category': 'Usage'
        },
        {
            'question': 'What happens if a threat is detected?',
            'answer': 'If a threat is detected, you will receive a detailed analysis showing the type of threat, confidence level, and specific indicators that were found. The system will also provide recommendations for next steps.',
            'category': 'Detection'
        }
    ]

    # Add FAQs to database
    for faq in sample_faqs:
        new_faq = FAQ(
            question=faq['question'],
            answer=faq['answer'],
            category=faq['category']
        )
        db.session.add(new_faq)
    db.session.commit()
    print("Sample FAQs added successfully!")

if __name__ == '__main__':
    add_sample_faqs()
