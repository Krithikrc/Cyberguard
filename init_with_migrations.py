from app import app, db
from flask_migrate import Migrate
from models.user import User
from models.threat import Threat
from models.faq import FAQ
from models.chat_history import ChatHistory
from models.feedback import Feedback
from werkzeug.security import generate_password_hash
from datetime import datetime

def init_db():
    # Initialize Flask-Migrate
    migrate = Migrate(app, db)
    
    with app.app_context():
        # Create all database tables
        db.create_all()
        
        # Check if test user already exists
        test_user = User.query.filter_by(email='test@example.com').first()
        if not test_user:
            # Create test user
            test_user = User(
                username='testuser',
                email='test@example.com',
                password_hash=generate_password_hash('testpassword')
            )
            db.session.add(test_user)
            db.session.commit()
            print("Test user created successfully!")
        else:
            print("Test user already exists!")
        
        print("Database initialized successfully!")
        print("Test user:")
        print(f"Username: {test_user.username}")
        print("Password: testpassword")
        print(f"Email: {test_user.email}")

if __name__ == "__main__":
    init_db()
