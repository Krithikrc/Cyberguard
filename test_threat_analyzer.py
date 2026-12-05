import sys
import json
from models.threat_analyzer import ThreatAnalyzer

def print_result(title: str, result: dict) -> None:
    """Print analysis results in a formatted way."""
    print(f"\n{'='*80}")
    print(f" {title} ")
    print(f"{'='*80}")
    
    if not isinstance(result, dict):
        print("Invalid result format:")
        print(result)
        return
    
    # Print basic threat info
    threat_type = result.get('threat_type', 'unknown').upper()
    print(f"THREAT TYPE: {threat_type}")
    
    # Print details if available
    if 'details' in result and isinstance(result['details'], dict):
        details = result['details']
        
        # Print confidence
        confidence = details.get('confidence', 0)
        if isinstance(confidence, (int, float)):
            print(f"CONFIDENCE: {confidence*100:.1f}%")
        
        # Print analysis
        if 'analysis' in details:
            print(f"ANALYSIS: {details['analysis']}")
        
        # Print reasons if available
        if 'reasons' in details and details['reasons']:
            print("\nREASONS:")
            for reason in details['reasons']:
                print(f"- {reason}")
        
        # Print recommendation
        if 'recommendation' in details:
            print(f"\nRECOMMENDATION: {details['recommendation']}")
        
        # Print extracted data if available
        if 'extracted_data' in details:
            print("\nEXTRACTED DATA:")
            for key, value in details['extracted_data'].items():
                print(f"- {key}: {value}")
    
    print("="*80)

def test_urls():
    """Test URL analysis with various examples."""
    urls = [
        # Safe URLs
        "https://www.google.com",
        "https://github.com/features",
        
        # Suspicious URLs
        "http://example.com/login.php?user=admin",
        "https://free-gift-cards.xyz/claim",
        
        # Phishing URLs
        "https://www.paypal.com.secure-update-account.com/login",
        "http://accounts-gmail-security.com/verify",
        
        # Malware URLs
        "http://windowsupdate-center.tech/update.exe",
        "http://secure-amazon-billing.com/invoice"
    ]
    
    analyzer = ThreatAnalyzer()
    
    for url in urls:
        print(f"\nTesting URL: {url}")
        result = analyzer.analyze_url(url)
        print_result("URL ANALYSIS RESULT", result)

def test_texts():
    """Test text analysis with various examples."""
    texts = [
        # Safe text
        "Hello, how are you doing today? This is a normal message.",
        
        # Suspicious text
        "Your account has been locked. Please click here to verify: http://example.com/login",
        
        # Phishing text
        "[HDFC BANK] Your Credit Card Reward Points worth ₹4,566 are expiring! Redeem now: http://hdfc-points-redeem.com",
        
        # Scam text
        "Congratulations! You've won a free iPhone! Click here to claim your prize!",
        
        # Malware text
        "Urgent: Your computer is infected! Download this update to remove viruses: http://antivirus-update.com/install.exe"
    ]
    
    analyzer = ThreatAnalyzer()
    
    for i, text in enumerate(texts, 1):
        print(f"\nTesting Text Example {i}:")
        print("-" * 30)
        print(text[:150] + ("..." if len(text) > 150 else ""))
        result = analyzer.analyze_text(text)
        print_result("TEXT ANALYSIS RESULT", result)

if __name__ == "__main__":
    print("="*80)
    print(" CYBERGUARD THREAT ANALYZER - SAFE BY DEFAULT ")
    print("="*80)
    
    print("\n1. Testing URL Analysis")
    print("-" * 40)
    test_urls()
    
    print("\n2. Testing Text Analysis")
    print("-" * 40)
    test_texts()
    
    print("\nAnalysis complete!")
