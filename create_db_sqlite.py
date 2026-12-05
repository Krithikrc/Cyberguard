import sqlite3
import os
from werkzeug.security import generate_password_hash
from datetime import datetime

def create_database():
    # Create instance directory if it doesn't exist
    os.makedirs('instance', exist_ok=True)
    
    # Connect to SQLite database (creates it if it doesn't exist)
    conn = sqlite3.connect('instance/cyberguard.db')
    cursor = conn.cursor()
    
    # Create user table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS user (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username VARCHAR(80) UNIQUE NOT NULL,
        email VARCHAR(120) UNIQUE NOT NULL,
        password_hash VARCHAR(128),
        date_created DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    ''')
    
    # Create threat table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS threat (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        input_type VARCHAR(20),
        input_content TEXT,
        status VARCHAR(20) DEFAULT 'safe',
        threat_type VARCHAR(100) DEFAULT 'safe',
        confidence FLOAT DEFAULT 0.0,
        threat_details TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES user (id)
    )
    ''')
    
    # Create test user
    password_hash = generate_password_hash('testpassword')
    cursor.execute('''
    INSERT OR IGNORE INTO user (username, email, password_hash)
    VALUES (?, ?, ?)
    ''', ('testuser', 'test@example.com', password_hash))
    
    # Commit changes and close connection
    conn.commit()
    conn.close()
    
    print("Database initialized successfully!")
    print("Database file: instance/cyberguard.db")
    print("Test user created:")
    print("Username: testuser")
    print("Password: testpassword")
    print("Email: test@example.com")

if __name__ == "__main__":
    create_database()
