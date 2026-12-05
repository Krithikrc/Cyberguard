import sys
import json
from models.threat_analyzer import ThreatAnalyzer

def print_result(url, result):
    print("\n" + "="*80)
    print(f"URL: {url}")
    print("-"*80)
    
    if not isinstance(result, dict):
        print("ERROR: Invalid result format")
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
        if 'reasons' in details and isinstance(details['reasons'], list) and details['reasons']:
            print("\nREASONS:")
            for reason in details['reasons']:
                print(f"- {reason}")
        
        # Print recommendation
        if 'recommendation' in details:
            print(f"\nRECOMMENDATION: {details['recommendation']}")
    
    print("="*80)

def test_urls():
    urls = [
        "https://www.google.com",  # Safe
        "http://example.com/login.php?user=admin",  # Suspicious
        "https://www.paypal.com.secure-update-account.com/login",  # Phishing
        "http://malware.example.com/download.exe",  # Malicious
        "https://github.com/security-tools"  # Safe
    ]
    
    print("Initializing ThreatAnalyzer...")
    try:
        analyzer = ThreatAnalyzer()
        print("ThreatAnalyzer initialized successfully\n")
    except Exception as e:
        print(f"Failed to initialize ThreatAnalyzer: {e}")
        return
    
    for url in urls:
        try:
            result = analyzer.analyze_url(url)
            print_result(url, result)
        except Exception as e:
            print(f"\nError analyzing {url}: {e}")

if __name__ == "__main__":
    test_urls()
