import sys
import os

# Add the project root to the Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from models.safe_analyzer import SafeThreatAnalyzer

def test_google_url():
    """Test that google.com is correctly identified as safe."""
    print("Testing Google URL...")
    analyzer = SafeThreatAnalyzer()
    
    # Test Google URL
    google_url = "https://www.google.com"
    result = analyzer.analyze_url(google_url)
    
    print("\nAnalysis for Google URL:")
    print(f"URL: {google_url}")
    print(f"Threat Type: {result.get('threat_type', 'unknown')}")
    
    if 'details' in result:
        details = result['details']
        print(f"Confidence: {details.get('confidence', 'N/A')}")
        print(f"Analysis: {details.get('analysis', 'N/A')}")
        
        if 'reasons' in details and details['reasons']:
            print("\nReasons:")
            for reason in details['reasons']:
                print(f"- {reason}")
    
    # Verify it's marked as safe
    assert result.get('threat_type') == 'safe', "Google URL should be marked as safe"
    print("\n✓ Test passed: Google URL is correctly identified as safe")

def test_phishing_url():
    """Test that a known phishing URL is correctly identified."""
    print("\nTesting phishing URL...")
    analyzer = SafeThreatAnalyzer()
    
    # Test phishing URL
    phish_url = "https://www.paypal.com.secure-update-account.com/login"
    result = analyzer.analyze_url(phish_url)
    
    print("\nAnalysis for Phishing URL:")
    print(f"URL: {phish_url}")
    print(f"Threat Type: {result.get('threat_type', 'unknown')}")
    
    if 'details' in result:
        details = result['details']
        print(f"Confidence: {details.get('confidence', 'N/A')}")
        print(f"Analysis: {details.get('analysis', 'N/A')}")
        
        if 'reasons' in details and details['reasons']:
            print("\nReasons:")
            for reason in details['reasons']:
                print(f"- {reason}")
    
    # Verify it's marked as phishing
    assert result.get('threat_type') == 'phishing', "Phishing URL should be marked as phishing"
    print("\n✓ Test passed: Phishing URL is correctly identified")

if __name__ == "__main__":
    print("="*80)
    print(" SAFE THREAT ANALYZER TEST ")
    print("="*80)
    
    test_google_url()
    test_phishing_url()
    
    print("\nAll tests completed!")
