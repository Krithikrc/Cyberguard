from models.threat_analyzer import ThreatAnalyzer

# Initialize the analyzer
analyzer = ThreatAnalyzer()

# Test Google URL
google_url = "https://www.google.com"
result = analyzer.analyze_url(google_url)

print("Analysis for Google URL:")
print(f"Threat Type: {result.get('threat_type', 'unknown')}")
print("Details:")
for key, value in result.get('details', {}).items():
    if isinstance(value, (str, int, float, bool)):
        print(f"- {key}: {value}")
    elif isinstance(value, list):
        print(f"- {key}:")
        for item in value:
            print(f"  - {item}")
