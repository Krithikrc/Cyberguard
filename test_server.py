import requests

def test_server():
    try:
        response = requests.get('http://localhost:5000')
        print("Status code:", response.status_code)
        print("Response content (first 500 chars):")
        print(response.text[:500])
    except Exception as e:
        print("Error:", str(e))

if __name__ == "__main__":
    test_server()
