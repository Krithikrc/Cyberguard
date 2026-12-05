import sys
import os

# Add the project root to the Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from models.threat_analyzer import ThreatAnalyzer

def test_google_url():
    """Test that google.com is correctly identified as safe."""
    print("Testing Google URL...")
    analyzer = ThreatAnalyzer()
    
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

if __name__ == "__main__":
    test_google_url()
