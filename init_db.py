"""
Initialize the SQLite database `hids.db` and insert a default admin user.
This uses only Python stdlib (hashlib) so it can run before installing Flask.
"""
import sqlite3
import os
import secrets
from passlib.hash import pbkdf2_sha256

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'hids.db')

USERNAME = 'admin'
PASSWORD = 'password123'  # default test password; change in production

def create_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL
        )
    ''')
    conn.commit()

    # create default user if not exists
    cur.execute('SELECT id FROM users WHERE username=?',(USERNAME,))
    if cur.fetchone():
        print('Default user already exists in DB.')
    else:
        # Use PBKDF2-SHA256 via passlib to store the password securely.
        # We choose a high iteration count for better resistance (adjust for your CPU/time budget).
        hashed = pbkdf2_sha256.using(rounds=200_000).hash(PASSWORD)
        # store hashed password; salt is embedded in the hash, but keep a placeholder column
        cur.execute('INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)',
                    (USERNAME, hashed, ''))
        conn.commit()
        print(f'Created default user: {USERNAME}')

    conn.close()

if __name__ == '__main__':
    create_db()
    print('DB initialized at:', DB_PATH)
