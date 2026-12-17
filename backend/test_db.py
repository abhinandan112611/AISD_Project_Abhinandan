
from app.database import engine

try:
    with engine.connect() as connection:
        print("SUCCESS: Connected to PostgreSQL!")
        print("Database connection is working.")

except Exception as error:
    print("ERROR: Database connection failed.")
    print(error)
