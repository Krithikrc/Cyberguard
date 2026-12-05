from datetime import datetime
from app import app, db
from werkzeug.security import generate_password_hash, check_password_hash

# Define the User model here since we can't import it directly
class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    date_created = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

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
            email='test@example.com'
        )
        test_user.set_password('testpassword')
        
        # Add to database
        db.session.add(test_user)
        db.session.commit()
        print("Test user created successfully!")
        print("Username: testuser")
        print("Password: testpassword")

if __name__ == "__main__":
    from datetime import datetime
    from werkzeug.security import check_password_hash
    create_test_user()
