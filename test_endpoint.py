import requests
import json

# Test with a safe input
safe_input = "https://secure-payments-update.com/verify"
response = requests.post(
    'http://localhost:5000/analyze',
    json={"type": "url", "content": safe_input},
    headers={"Content-Type": "application/json"}
)
print("Safe input test:")
print(json.dumps(response.json(), indent=2))
print("\n" + "="*80 + "\n")

# Test with an unsafe input
unsafe_input = "http://malicious-site.com/steal-info"
response = requests.post(
    'http://localhost:5000/analyze',
    json={"type": "url", "content": unsafe_input},
    headers={"Content-Type": "application/json"}
)
print("Unsafe input test:")
print(json.dumps(response.json(), indent=2))
