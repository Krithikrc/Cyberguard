import requests
import json
from getpass import getpass

class TestClient:
    def __init__(self, base_url='http://localhost:5000'):
        self.base_url = base_url
        self.session = requests.Session()
        self.logged_in = False
    
    def login(self, username, password):
        """Login to the application"""
        try:
            response = self.session.post(
                f"{self.base_url}/login",
                data={
                    'username': username,
                    'password': password,
                    'remember_me': 'y'
                },
                allow_redirects=True
            )
            self.logged_in = response.status_code == 200
            return self.logged_in
        except Exception as e:
            print(f"Login failed: {str(e)}")
            return False
    
    def analyze(self, input_type, content):
        """Send a request to the analyze endpoint"""
        if not self.logged_in:
            raise Exception("Not logged in. Call login() first.")
        
        try:
            response = self.session.post(
                f"{self.base_url}/analyze",
                json={
                    'type': input_type,
                    'content': content
                },
                headers={'Content-Type': 'application/json'}
            )
            
            print(f"\nStatus Code: {response.status_code}")
            print("Response Headers:", response.headers)
            print("Response Content:")
            
            try:
                print(json.dumps(response.json(), indent=2))
            except:
                print(response.text)
                
            return response
            
        except Exception as e:
            print(f"Request failed: {str(e)}")
            return None

def main():
    # Create a test client
    client = TestClient()
    
    # Get credentials
    print("=== CyberGuard Test Client ===")
    username = input("Username: ")
    password = getpass("Password: ")
    
    # Login
    print("\nLogging in...")
    if not client.login(username, password):
        print("Login failed. Please check your credentials.")
        return
    
    print("\nLogin successful!")
    
    # Test with a safe input
    print("\nTesting safe input...")
    safe_input = "https://secure-payments-update.com/verify"
    client.analyze("url", safe_input)
    
    # Test with an unsafe input
    print("\nTesting unsafe input...")
    unsafe_input = "http://malicious-site.com/steal-info"
    client.analyze("url", unsafe_input)

if __name__ == "__main__":
    main()
