from app import app, db, User, Threat, FAQ, ChatHistory, Feedback
from werkzeug.security import generate_password_hash
from datetime import datetime
import os

def init_database():
    # Ensure the instance directory exists
    instance_path = os.path.join(os.getcwd(), 'instance')
    os.makedirs(instance_path, exist_ok=True)
    
    # Print the database path for debugging
    db_path = os.path.join(instance_path, 'cyberguard.db')
    print(f"Initializing database at: {db_path}")
    
    with app.app_context():
        # Drop all existing tables
        db.drop_all()
        print("Dropped all existing tables")
        
        # Create all tables
        db.create_all()
        print("Created all tables")
        
        # Create a test user
        test_user = User(
            username='testuser',
            email='test@example.com',
            password_hash=generate_password_hash('testpassword')
        )
        db.session.add(test_user)
        
        # Create a sample threat
        threat = Threat(
            user=test_user,
            input_type='text',
            input_content='Sample malicious content',
            status='threat',
            threat_type='malware',
            confidence=0.95,
            threat_details='{"reason": "Sample threat for testing"}'
        )
        db.session.add(threat)
        
        # Commit changes
        db.session.commit()
        
        print("\nDatabase initialized successfully!")
        print("Test user created:")
        print(f"Username: testuser")
        print(f"Password: testpassword")
        print(f"Email: test@example.com")
        print("\nYou can now run the application with: python app.py")

if __name__ == "__main__":
    init_database()
