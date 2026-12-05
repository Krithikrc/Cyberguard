import sqlite3
from werkzeug.security import generate_password_hash
from datetime import datetime

def add_test_user():
    # Connect to the SQLite database
    conn = sqlite3.connect('instance/cyberguard.db')
    cursor = conn.cursor()
    
    try:
        # Create the user table if it doesn't exist
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS user (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username VARCHAR(80) UNIQUE NOT NULL,
            email VARCHAR(120) UNIQUE NOT NULL,
            password_hash VARCHAR(128),
            date_created DATETIME
        )
        ''')
        
        # Check if test user already exists
        cursor.execute("SELECT id FROM user WHERE username = ?", ('testuser',))
        if cursor.fetchone() is not None:
            print("Test user already exists!")
            return
        
        # Create test user
        password_hash = generate_password_hash('testpassword')
        current_time = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        
        cursor.execute('''
        INSERT INTO user (username, email, password_hash, date_created)
        VALUES (?, ?, ?, ?)
        ''', ('testuser', 'test@example.com', password_hash, current_time))
        
        # Commit changes
        conn.commit()
        print("Test user created successfully!")
        print("Username: testuser")
        print("Password: testpassword")
        
    except Exception as e:
        print(f"Error: {str(e)}")
    finally:
        conn.close()

if __name__ == "__main__":
    add_test_user()
