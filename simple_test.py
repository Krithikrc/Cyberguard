import os
import sys
from models.threat_analyzer import ThreatAnalyzer

def print_threat_analysis(result):
    """Print threat analysis results in a formatted way"""
    if not isinstance(result, dict):
        print("❌ Invalid result format")
        print(result)
        return
    
    # Get basic info
    threat_type = result.get('threat_type', 'unknown').upper()
    details = result.get('details', {})
    
    # Set color based on threat type
    colors = {
        'SAFE': '\033[92m',      # Green
        'SUSPICIOUS': '\033[93m', # Yellow
        'MALICIOUS': '\033[91m',  # Red
        'PHISHING': '\033[91m',   # Red
        'UNKNOWN': '\033[94m'     # Blue
    }
    color = colors.get(threat_type, '\033[0m')
    reset = '\033[0m'
    
    # Print header
    print("\n" + "="*80)
    print(f"{color}🔍 THREAT ANALYSIS: {threat_type}{reset}")
    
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
        print(f"\n{color}Recommendation: {details['recommendation']}{reset}")
    
    print("="*80 + "\n")

def test_url_analysis():
    print("🚀 Testing URL Analysis")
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
    
    # Test URLs with different threat levels
    test_urls = [
        # Safe URLs
        {"url": "https://www.google.com", "description": "Legitimate website"},
        {"url": "https://github.com/security-tools", "description": "Legitimate security tools"},
        
        # Suspicious URLs
        {"url": "http://example.com/account/login.php", "description": "HTTP login page"},
        {"url": "https://bit.ly/3x8y9z0", "description": "Shortened URL"},
        
        # Phishing URLs
        {"url": "https://www.paypal.com.secure-update-account.com/login", "description": "PayPal phishing"},
        {"url": "http://secure-bankofamerica.com/verify", "description": "Bank phishing"},
        
        # Malicious URLs
        {"url": "http://malware.example.com/download.exe", "description": "Malware download"},
        {"url": "https://free-virus-scanner.com/install", "description": "Fake AV"}
    ]
    
    for test in test_urls:
        url = test['url']
        print(f"\n{'='*40} TESTING {'='*40}")
        print(f"URL: {url}")
        print(f"Description: {test['description']}")
        print("-"*80)
        
        try:
            result = analyzer.analyze_url(url)
            print_threat_analysis(result)
            
        except Exception as e:
            print(f"❌ Error analyzing URL: {e}")
            import traceback
            traceback.print_exc()
            
        except Exception as e:
            print(f"❌ Error analyzing URL: {e}")
            import traceback
            traceback.print_exc()

def main():
    # Redirect stdout to a file
    original_stdout = sys.stdout
    with open('test_output.txt', 'w', encoding='utf-8') as f:
        sys.stdout = f
        try:
            test_url_analysis()
            print("\n✅ Test completed!")
        except Exception as e:
            print(f"\n❌ Test failed: {e}")
            import traceback
            traceback.print_exc()
        finally:
            sys.stdout = original_stdout
    
    # Print a message to the console
    print("Test completed. Check test_output.txt for detailed results.")

if __name__ == "__main__":
    main()
