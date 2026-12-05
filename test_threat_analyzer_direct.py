from models.threat_analyzer import ThreatAnalyzer

def test_analyzer():
    # Initialize the threat analyzer
    analyzer = ThreatAnalyzer()
    
    # Test with a known safe input
    safe_input = "https://secure-payments-update.com/verify"
    print("Testing safe input:", safe_input)
    result = analyzer.analyze("url", safe_input)
    print("Result:", result)
    
    # Test with an unsafe input
    unsafe_input = "http://malicious-site.com/steal-info"
    print("\nTesting unsafe input:", unsafe_input)
    result = analyzer.analyze("url", unsafe_input)
    print("Result:", result)

if __name__ == "__main__":
    test_analyzer()
