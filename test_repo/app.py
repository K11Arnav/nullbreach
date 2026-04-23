"""
Vulnerable Flask app for testing NULLBREACH
Contains SQL injection and auth bypass vulnerabilities
"""

from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)

def get_db():
    conn = sqlite3.connect('app.db')
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/api/users')
def search_users():
    """SQL injection vulnerability - search parameter directly interpolated"""
    name = request.args.get('name', '')
    
    conn = get_db()
    cursor = conn.cursor()
    
    # VULNERABLE: Direct string interpolation
    query = f"SELECT * FROM users WHERE name LIKE '%{name}%'"
    cursor.execute(query)
    
    results = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return jsonify(results)

@app.route('/admin/panel')
def admin_panel():
    """JWT auth bypass - 'alg: none' accepted"""
    auth = request.headers.get('Authorization', '')
    
    if auth.startswith('Bearer '):
        token = auth[7:]
        
        # VULNERABLE: No proper JWT verification
        # This accepts tokens with alg: none
        if token == 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9':
            return jsonify({'admin': True, 'secret': 'TOP_SECRET'})
    
    return jsonify({'error': 'Unauthorized'}), 401

@app.route('/api/orders/<int:order_id>')
def get_order(order_id):
    """IDOR vulnerability - no ownership check"""
    conn = get_db()
    cursor = conn.cursor()
    
    # VULNERABLE: Returns any order without checking ownership
    cursor.execute(f"SELECT * FROM orders WHERE id = {order_id}")
    order = cursor.fetchone()
    conn.close()
    
    if order:
        return jsonify(dict(order))
    return jsonify({'error': 'Not found'}), 404

if __name__ == '__main__':
    # Initialize DB
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER, name TEXT, email TEXT)')
    cursor.execute('CREATE TABLE IF NOT EXISTS orders (id INTEGER, user_id INTEGER, item TEXT)')
    cursor.execute("INSERT OR IGNORE INTO users VALUES (1, 'test', 'test@test.com')")
    cursor.execute("INSERT OR IGNORE INTO orders VALUES (1, 1, 'Item A')")
    conn.commit()
    conn.close()
    
    app.run(debug=True, port=5000)