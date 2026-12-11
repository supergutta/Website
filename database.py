import sqlite3
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATABASE = BASE / "instance" / "users.db"

def init_database():
    DATABASE.parent.mkdir(exist_ok=True)

    with sqlite3.connect(DATABASE) as conn:
        with open(BASE / "database.sql", encoding="utf-8") as file:
            conn.executescript(file.read())

    print("Database ready!")

if __name__ == "__main__":
    init_database()
