# Copyright (C) 2026  Rick Metz
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = "/app/challenge.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL)")
    c.execute("CREATE TABLE IF NOT EXISTS flags (id INTEGER PRIMARY KEY, flag TEXT)")
    
    # Insert sample products
    products = [
        ("Widget A", 19.99),
        ("Widget B", 29.99),
        ("Gadget Pro", 99.99),
        ("Gadget Lite", 49.99),
    ]
    c.executemany("INSERT OR IGNORE INTO products (name, price) VALUES (?, ?)", products)
    
    # Insert the flag
    c.execute("INSERT OR IGNORE INTO flags (flag) VALUES (?)", ("FLAG{sqli_1s_cl4ss1c_but_d34dly}",))
    
    conn.commit()
    conn.close()

init_db()

@app.route("/search")
def search():
    q = request.args.get("q", "")
    # VULNERABLE: Direct string concatenation
    query = f"SELECT name, price FROM products WHERE name LIKE '%{q}%'"
    
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    try:
        c.execute(query)
        results = c.fetchall()
        return jsonify({"query": query, "results": [{"name": r[0], "price": r[1]} for r in results]})
    except sqlite3.Error as e:
        return jsonify({"query": query, "error": str(e)}), 500
    finally:
        conn.close()

@app.route("/")
def index():
    return jsonify({
        "message": "Vulnerable search API. Use /search?q=<query>",
        "hint": "Try: ' OR 1=1--"
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)