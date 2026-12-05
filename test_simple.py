import sys
import json
from models.threat_analyzer import ThreatAnalyzer

def test_analyzer():
    print("Testing Threat Analyzer")
    print("=======================")
    
    # Initialize the analyzer
    print("Initializing ThreatAnalyzer...")
    try:
        analyzer = ThreatAnalyzer()
        print("ThreatAnalyzer initialized successfully")
    except Exception as e:
        print(f"Failed to initialize ThreatAnalyzer: {e}")
        import traceback
        traceback.print_exc()
        return
    
    # Test URLs
    test_urls = [
        "https://www.google.com",
        "http://example.com/login.php?user=admin",
        "https://www.paypal.com.secure-update-account.com",
        "https://github.com/security-tools"
    ]
    
    for url in test_urls:
        print("\n" + "-" * 80)
        print(f"Testing URL: {url}")
        
        try:
            result = analyzer.analyze_url(url)
            print("\nResult:")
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
            
            # Print raw result for debugging
            print("\nRaw result:")
            print(json.dumps(result, indent=2, default=str))
            
        except Exception as e:
            print(f"Error analyzing URL: {e}")
            import traceback
            traceback.print_exc()

if __name__ == "__main__":
    test_analyzer()
