from app import app, db
from datetime import datetime
from werkzeug.security import generate_password_hash

# Define the User model directly in the script
class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    date_created = db.Column(db.DateTime, default=datetime.utcnow)
    threats = db.relationship('Threat', backref='user', lazy=True)

class Threat(db.Model):
    __tablename__ = 'threat'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    input_type = db.Column(db.String(20))
    input_content = db.Column(db.Text)
    status = db.Column(db.String(20), default='safe')
    threat_type = db.Column(db.String(100), default='safe')
    confidence = db.Column(db.Float, default=0.0)
    threat_details = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)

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
        print("Email: test@example.com")

if __name__ == "__main__":
    init_db()
