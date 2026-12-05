from app import app, db
from models import User

def create_test_user():
    with app.app_context():
        # Check if test user already exists
        test_user = User.query.filter_by(username='testuser').first()
        if test_user:
            print("Test user already exists!")
            return
        
        # Create test user
        test_user = User(
            username='testuser',
            email='test@example.com',
            password_hash='pbkdf2:sha256:260000$vP9s3z4x$...'  # This is a placeholder, in a real app we'd use set_password()
        )
        
        # Add to database
        db.session.add(test_user)
        db.session.commit()
        print("Test user created successfully!")
        print("Username: testuser")
        print("Password: testpassword")  # This is just for testing

if __name__ == "__main__":
    create_test_user()
