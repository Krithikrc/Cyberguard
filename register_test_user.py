from app import create_app, db
from models.user import User
from werkzeug.security import generate_password_hash

app = create_app()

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
            password_hash=generate_password_hash('testpassword')
        )
        
        # Add to database
        db.session.add(test_user)
        db.session.commit()
        print("Test user created successfully!")
        print("Username: testuser")
        print("Password: testpassword")  # This is just for testing

if __name__ == "__main__":
    create_test_user()
