import os
import sys
import json
from models.threat_analyzer import ThreatAnalyzer

def print_result(result, input_type, content):
    """Print analysis results in a formatted way"""
    try:
        # Print section header
        print("\n" + "="*80)
        print(f"ANALYSIS RESULTS - {input_type.upper()}")
        print("="*80)
        
        # Print input preview (truncate if too long)
        content_str = str(content)
        print(f"Input: {content_str[:200]}{'...' if len(content_str) > 200 else ''}")
        
        # Check if result has the expected structure
        if not isinstance(result, dict):
            print("\n❌ Invalid result format: Expected a dictionary")
            print(f"Type received: {type(result)}")
            print(f"Value: {result}")
            return
            
        if 'threat_type' not in result:
            print("\n❌ Invalid result format - missing 'threat_type'")
            print(json.dumps(result, indent=2))
            return
        
        # Print threat type with emoji
        threat_emojis = {
            'safe': '✅',
            'malicious': '❌',
            'suspicious': '⚠️',
            'error': '❌',
            'warning': '⚠️',
            'info': 'ℹ️',
            'unknown': '❓'
        }
        
        threat_type = str(result['threat_type']).lower()
        emoji = threat_emojis.get(threat_type, '❓')
        print(f"\n{emoji} Threat Type: {threat_type.upper()}")
        
        # Print details if available
        if 'details' in result and isinstance(result['details'], dict):
            details = result['details']
            print("\nDetails:")
            
            # Print basic details
            for field in ['analysis', 'confidence', 'reasons']:
                if field in details:
                    value = details[field]
                    if isinstance(value, list):
                        print(f"  - {field.capitalize()}:")
                        for item in value:
                            print(f"    • {item}")
                    else:
                        print(f"  - {field.capitalize()}: {value}")
            
            # Print URL-specific information
            if input_type == 'url' and 'url_info' in details and isinstance(details['url_info'], dict):
                url_info = details['url_info']
                print("\nURL Information:")
                for field in ['domain', 'path', 'query', 'scheme']:
                    if field in url_info:
                        print(f"  - {field.capitalize()}: {url_info[field] or 'N/A'}")
            
            # Print features if available
            if 'features' in details and details['features'] and isinstance(details['features'], dict):
                print("\nFeatures:")
                features = details['features']
                for key, value in features.items():
                    print(f"  - {key}: {value}")
        
        # Print full result in debug mode
        debug = True  # Set to False to hide full result
        if debug:
            print("\nFull Result:")
            try:
                print(json.dumps(result, indent=2, default=str))
            except Exception as e:
                print(f"  Could not serialize result: {e}")
                print(f"  Raw result: {result}")
    
    except Exception as e:
        print(f"\n❌ Error in print_result: {str(e)}")
        print("Raw result:", result)
        import traceback
        traceback.print_exc()

def run_tests():
    """Run tests for different input types"""
    print("🚀 Initializing Threat Analyzer...")
    try:
        analyzer = ThreatAnalyzer()
        
        # Test URLs
        test_urls = [
            "https://www.google.com",
            "http://example.com/login.php?user=admin",
            "https://www.paypal.com.secure-update-account.com",
            "https://github.com/cyber/security-tools"
        ]
        
        print("\n" + "="*80)
        print("🔗 TESTING URL ANALYSIS")
        print("="*80)
        for url in test_urls:
            print("\n" + "-"*60)
            print(f"Testing URL: {url}")
            print("-"*60)
            try:
                result = analyzer.analyze_url(url)
                print_result(result, 'url', url)
            except Exception as e:
                print(f"❌ Error testing URL {url}: {str(e)}")
        
        # Test text
        test_texts = [
            "Your account has been suspended. Please login to verify your details.",
            "You've won a free iPhone! Click here to claim your prize!",
            "This is a normal message with no threats.",
            "URGENT: Your bank account has been locked. Please verify your information immediately."
        ]
        
        print("\n" + "="*80)
        print("📝 TESTING TEXT ANALYSIS")
        print("="*80)
        for text in test_texts:
            print("\n" + "-"*60)
            print("Testing Text:")
            print(f"\"{text[:100]}{'...' if len(text) > 100 else ''}\"")
            print("-"*60)
            try:
                result = analyzer.analyze_text(text)
                print_result(result, 'text', text)
            except Exception as e:
                print(f"❌ Error analyzing text: {str(e)}")
        
        # Test file path
        test_file = os.path.abspath(__file__)  # Use this script as a test file
        print("\n" + "="*80)
        print("📂 TESTING FILE ANALYSIS")
        print("="*80)
        print(f"Testing file: {test_file}")
        try:
            result = analyzer.analyze_file(test_file)
            print_result(result, 'file', test_file)
        except Exception as e:
            print(f"❌ Error analyzing file: {str(e)}")
        
        print("\n✅ All tests completed!")
        
    except Exception as e:
        print(f"\n❌ Error initializing ThreatAnalyzer: {str(e)}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    run_tests()
