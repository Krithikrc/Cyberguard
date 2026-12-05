import sqlite3
from app import app

def check_database():
    db_path = 'instance/cyberguard.db'
    print(f"Checking database at: {db_path}")
    
    try:
        # Connect to the SQLite database
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        # List all tables
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = cursor.fetchall()
        
        print("\nTables in the database:")
        for table in tables:
            print(f"- {table[0]}")
            
            # Show columns for each table
            cursor.execute(f"PRAGMA table_info({table[0]});")
            columns = cursor.fetchall()
            print(f"  Columns: {', '.join([col[1] for col in columns])}")
        
        # Check if users table exists and has data
        cursor.execute("SELECT * FROM user LIMIT 1;")
        user = cursor.fetchone()
        if user:
            print("\nTest user found in database:")
            print(f"Username: {user[1]}")
            print(f"Email: {user[2]}")
        else:
            print("\nNo users found in the database")
        
        conn.close()
        
    except Exception as e:
        print(f"\nError accessing database: {str(e)}")
        print("Make sure the database file exists and is not locked by another process.")

if __name__ == "__main__":
    check_database()
