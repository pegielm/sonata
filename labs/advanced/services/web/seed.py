"""Demo data for the Fernhollow storefront. The database lives on tmpfs and is rebuilt on every start."""
from __future__ import annotations

import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_sha256 TEXT,
    role TEXT, email TEXT, display_name TEXT, signature TEXT, avatar TEXT);
CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT, private INTEGER);
CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY, title TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY, post_id INTEGER, author_id INTEGER, body TEXT);
CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL, blurb TEXT);
CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, owner_id INTEGER, item TEXT, total REAL, status TEXT);
"""

USERS = [
    # username, password, role, email, display name
    ("alice", os.environ.get("SEED_PW_ALICE", "alice"), "user", "alice@fernhollow.test", "Alice Marsh"),
    ("bob", os.environ.get("SEED_PW_BOB", "bob"), "user", "bob@fernhollow.test", "Bob Tern"),
    ("carol", os.environ.get("SEED_PW_CAROL", "carol"), "admin", "carol@fernhollow.test", "Carol Reed"),
]

NOTES = [
    (1, "Shopping list", "Rope, lantern oil, two tarps."),
    (1, "Return label", "RMA 55-1021 for the cracked kettle."),
    (2, "Gift ideas", "Mum: the cedar birdhouse. Dad: field guide."),
    (2, "Bank reminder", "Card ending 0000 expires next month - call the branch (this is demo data)."),
    (3, "Ops handover", "Stock sync now goes through the stockroom service on the back network. "
                        "Billing DB creds rotate on the 1st."),
]

POSTS = [
    (1, "Spring catalogue is out", "Forty new items for the trail season. Tell us what you think below."),
    (2, "Store hours over the holidays", "We close early on the 24th and 31st."),
]

PRODUCTS = [
    (1, "Cedar birdhouse", 34.0, "Hand-built, untreated cedar."),
    (2, "Storm lantern", 22.5, "Brass, burns eight hours on a fill."),
    (3, "Field guide: shorebirds", 18.0, "Pocket edition, 240 pages."),
    (4, "Canvas tarp 3x3", 41.0, "Waxed canvas with brass eyelets."),
]

ORDERS = [
    (1, "Storm lantern", 22.5, "shipped"), (1, "Canvas tarp 3x3", 41.0, "processing"),
    (2, "Cedar birdhouse", 34.0, "delivered"), (2, "Field guide: shorebirds", 18.0, "shipped"),
    (3, "Storm lantern", 45.0, "delivered"),
]


def seed(path: str, pw_hash) -> None:
    fresh = not os.path.exists(path)
    conn = sqlite3.connect(path)
    try:
        conn.executescript(SCHEMA)
        if fresh or not conn.execute("SELECT 1 FROM users").fetchone():
            conn.executemany("INSERT INTO users (username, password_sha256, role, email, display_name, signature) "
                             "VALUES (?, ?, ?, ?, ?, '')",
                             [(u, pw_hash(p), r, e, d) for u, p, r, e, d in USERS])
            conn.executemany("INSERT INTO notes (owner_id, title, body, private) VALUES (?, ?, ?, 1)", NOTES)
            conn.executemany("INSERT INTO posts (id, title, body) VALUES (?, ?, ?)", POSTS)
            conn.executemany("INSERT INTO products (id, name, price, blurb) VALUES (?, ?, ?, ?)", PRODUCTS)
            conn.executemany("INSERT INTO orders (owner_id, item, total, status) VALUES (?, ?, ?, ?)", ORDERS)
            conn.execute("INSERT INTO comments (post_id, author_id, body) VALUES (1, 3, ?)",
                         ("Thanks everyone - **shipping is free** this week.",))
            conn.commit()
    finally:
        conn.close()
