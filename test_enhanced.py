import sys
import json
from models.threat_analyzer import ThreatAnalyzer

def print_threat_analysis(result):
    """Print threat analysis results in a formatted way"""
    if not isinstance(result, dict):
        print("[ERROR] Invalid result format")
        print(result)
        return
    
    # Get basic info
    threat_type = result.get('threat_type', 'unknown').upper()
    details = result.get('details', {})
    
    # Print header
    print("\n" + "="*80)
    print(f"[ANALYSIS] THREAT TYPE: {threat_type}")
    
    # Print confidence
    confidence = details.get('confidence', 0) * 100
    print(f"Confidence: {confidence:.1f}%")
    
    # Print analysis
    if 'analysis' in details:
        print(f"\nAnalysis: {details['analysis']}")
    
    # Print reasons if available
    if 'reasons' in details and details['reasons']:
        print("\nReasons:")
        for reason in details['reasons']:
            print(f" - {reason}")
    
    # Print URL info
    if 'url_info' in details:
        print("\nURL Information:")
        url_info = details['url_info']
        print(f" - Full URL: {url_info.get('full_url', 'N/A')}")
        print(f" - Domain: {url_info.get('domain', 'N/A')}")
        print(f" - Path: {url_info.get('path', 'N/A')}")
    
    # Print recommendation
    if 'recommendation' in details:
        print(f"\n[RECOMMENDATION] {details['recommendation']}")
    
    print("="*80 + "\n")

def main():
    print("[TEST] Testing Enhanced Threat Detection")
    print("="*80)
    
    # Initialize analyzer
    print("Initializing ThreatAnalyzer...")
    try:
        analyzer = ThreatAnalyzer()
        print("✅ ThreatAnalyzer initialized successfully")
    except Exception as e:
        print(f"❌ Failed to initialize ThreatAnalyzer: {e}")
        import traceback
        traceback.print_exc()
        return
    
    # Test cases
    test_cases = [
        {"url": "https://www.google.com", "description": "Legitimate website"},
        {"url": "https://github.com/security-tools", "description": "Legitimate security tools"},
        {"url": "http://example.com/account/login.php", "description": "HTTP login page"},
        {"url": "https://bit.ly/3x8y9z0", "description": "Shortened URL"},
        {"url": "https://www.paypal.com.secure-update-account.com/login", "description": "PayPal phishing"},
        {"url": "http://secure-bankofamerica.com/verify", "description": "Bank phishing"},
        {"url": "http://malware.example.com/download.exe", "description": "Malware download"},
        {"url": "https://free-virus-scanner.com/install", "description": "Fake AV"}
    ]
    
    for test in test_cases:
        url = test['url']
        print(f"\n{'='*40} TESTING {'='*40}")
        print(f"URL: {url}")
        print(f"Description: {test['description']}")
        print("-"*80)
        
        try:
            result = analyzer.analyze_url(url)
            print_threat_analysis(result)
            
            # Print raw result for debugging
            print("Raw result:")
            print(json.dumps(result, indent=2, default=str))
            
        except Exception as e:
            print(f"❌ Error analyzing URL: {e}")
            import traceback
            traceback.print_exc()
    
    print("✅ Testing completed!")

if __name__ == "__main__":
    main()
