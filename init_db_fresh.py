from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash
from datetime import datetime
import os

# Create a minimal Flask app
app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///instance/cyberguard.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# Define the User model
class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    date_created = db.Column(db.DateTime, default=datetime.utcnow)

def init_db():
    # Create the database directory if it doesn't exist
    os.makedirs('instance', exist_ok=True)
    
    # Delete the existing database file if it exists
    db_file = 'instance/cyberguard.db'
    if os.path.exists(db_file):
        os.remove(db_file)
    
    # Create all tables
    with app.app_context():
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
        print(f"Database file: {os.path.abspath(db_file)}")
        print("Test user created:")
        print("Username: testuser")
        print("Password: testpassword")
        print("Email: test@example.com")

if __name__ == "__main__":
    init_db()
