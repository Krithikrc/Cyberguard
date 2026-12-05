import requests
import json

def test_endpoint():
    # Test with a safe input
    safe_input = "https://secure-payments-update.com/verify"
    print("Testing safe input:", safe_input)
    
    try:
        response = requests.post(
            'http://localhost:5000/analyze',
            json={"type": "url", "content": safe_input},
            headers={"Content-Type": "application/json"}
        )
        
        print("\nResponse status code:", response.status_code)
        print("Response headers:", response.headers)
        print("Response content:")
        print(response.text)  # Print raw response
        
        try:
            print("\nJSON response:")
            print(json.dumps(response.json(), indent=2))
        except Exception as e:
            print("Failed to parse JSON:", str(e))
            
    except Exception as e:
        print("Request failed:", str(e))

if __name__ == "__main__":
    test_endpoint()
