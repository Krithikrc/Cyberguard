from app import app, db
from models import User, Threat, FAQ, ChatHistory, Feedback
from werkzeug.security import generate_password_hash
from datetime import datetime

def init_db():
    with app.app_context():
        # Drop all tables
        db.drop_all()
        
        # Create all tables
        db.create_all()
        
        # Create test user
        test_user = User(
            username='testuser',
            email='test@example.com',
            password_hash=generate_password_hash('testpassword')
        )
        db.session.add(test_user)
        
        # Commit changes
        db.session.commit()
        
        print("Database initialized successfully!")
        print("Test user created:")
        print("Username: testuser")
        print("Password: testpassword")

if __name__ == "__main__":
    init_db()
