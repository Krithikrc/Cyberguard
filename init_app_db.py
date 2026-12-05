from app import app, db, User, Threat, FAQ, ChatHistory, Feedback
from werkzeug.security import generate_password_hash
from datetime import datetime

def init_database():
    # Create all database tables
    with app.app_context():
        # Drop all tables first to start fresh
        db.drop_all()
        
        # Create all tables
        db.create_all()
        
        # Create a test user
        test_user = User(
            username='testuser',
            email='test@example.com',
            password_hash=generate_password_hash('testpassword')
        )
        db.session.add(test_user)
        
        # Create a sample threat for testing
        threat = Threat(
            user=test_user,
            input_type='text',
            input_content='Sample malicious content',
            status='threat',
            threat_type='malware',
            confidence=0.95,
            threat_details='{"reason": "Detected potential malware"}'
        )
        db.session.add(threat)
        
        # Commit changes
        db.session.commit()
        
        print("Database initialized successfully!")
        print("Test user created:")
        print(f"Username: {test_user.username}")
        print("Password: testpassword")
        print(f"Email: {test_user.email}")
        print("\nYou can now run the application with: python app.py")

if __name__ == "__main__":
    init_database()
