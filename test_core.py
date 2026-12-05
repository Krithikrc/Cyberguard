import sys
import json
from models.threat_analyzer import ThreatAnalyzer

def test_single_url(url):
    print(f"\nTesting URL: {url}")
    print("=" * 80)
    
    try:
        analyzer = ThreatAnalyzer()
        result = analyzer.analyze_url(url)
        
        # Print basic info
        print(f"Threat Type: {result.get('threat_type', 'unknown')}")
        
        if 'details' in result:
            details = result['details']
            print(f"Confidence: {details.get('confidence', 'N/A')}")
            print(f"Analysis: {details.get('analysis', 'N/A')}")
            
            if 'reasons' in details and details['reasons']:
                print("\nReasons:")
                for reason in details['reasons']:
                    print(f"- {reason}")
            
            if 'recommendation' in details:
                print(f"\nRecommendation: {details['recommendation']}")
        
        return True
        
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    # Test a known safe URL
    test_single_url("https://www.google.com")
    
    # Test a suspicious URL
    test_single_url("http://example.com/login.php")
    
    # Test a potential phishing URL
    test_single_url("https://www.paypal.com.secure-update-account.com/login")
    
    # Test a malicious URL
    test_single_url("http://malware.example.com/download.exe")
