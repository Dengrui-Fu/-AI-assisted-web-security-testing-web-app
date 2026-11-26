# Common Remediation Patterns — Code Examples

## Input Validation

### Allowlist Validation
```python
ALLOWED_SORT_COLUMNS = {"name", "date", "price", "id"}

def get_sort_column(user_input: str) -> str:
    if user_input not in ALLOWED_SORT_COLUMNS:
        return "id"  # safe default
    return user_input
```

### Type & Format Validation
```python
import re

def validate_email(email: str) -> bool:
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))

def validate_integer_id(value: str) -> int:
    try:
        parsed = int(value)
        if parsed < 1 or parsed > 999999:
            raise ValueError("ID out of range")
        return parsed
    except (ValueError, TypeError):
        raise ValueError("Invalid ID format")
```

### Length Limits
```python
MAX_USERNAME_LENGTH = 64
MAX_COMMENT_LENGTH = 5000

def validate_length(value: str, max_len: int, field_name: str) -> str:
    if len(value) > max_len:
        raise ValueError(f"{field_name} exceeds maximum length of {max_len}")
    return value
```

## Output Encoding

### HTML Context
```python
import html
safe_output = html.escape(user_input)
# Converts < > & " ' to HTML entities
```

### URL Context
```python
from urllib.parse import quote
safe_url_param = quote(user_input, safe='')
```

### JavaScript Context
```python
import json
safe_js_value = json.dumps(user_input)
# Properly escapes quotes and special characters
```

## Parameterized Queries

### Python + SQLite
```python
cursor.execute("SELECT * FROM users WHERE id = ? AND status = ?", (user_id, status))
```

### Python + PostgreSQL (psycopg2)
```python
cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
```

### Python + SQLAlchemy ORM
```python
user = session.query(User).filter(User.id == user_id).first()
users = session.query(User).filter(User.name.like(f"%{search}%")).all()
```

## Password Hashing

### bcrypt (Recommended)
```python
import bcrypt

# Hash
hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))

# Verify
is_valid = bcrypt.checkpw(input_pass.encode('utf-8'), stored_hash)
```

### argon2 (Modern Alternative)
```python
from argon2 import PasswordHasher
ph = PasswordHasher()

# Hash
hashed = ph.hash(password)

# Verify
try:
    ph.verify(stored_hash, input_password)
except argon2.exceptions.VerifyMismatchError:
    print("Invalid password")
```

## Secure File Handling

### Safe File Upload
```python
import os
import uuid
from pathlib import Path

UPLOAD_DIR = Path("/app/uploads")
ALLOWED_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".pdf"}
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB

def save_upload(file) -> str:
    # Validate extension
    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"File type {ext} not allowed")

    # Validate size
    if file.content_length > MAX_FILE_SIZE:
        raise ValueError("File too large")

    # Generate safe filename (prevent path traversal)
    safe_name = f"{uuid.uuid4()}{ext}"
    save_path = UPLOAD_DIR / safe_name

    file.save(str(save_path))
    return safe_name
```

### Path Traversal Prevention
```python
from pathlib import Path

BASE_DIR = Path("/app/data")

def safe_file_access(user_filename: str) -> Path:
    # Resolve to absolute path and verify it's within BASE_DIR
    requested = (BASE_DIR / user_filename).resolve()
    if not str(requested).startswith(str(BASE_DIR.resolve())):
        raise ValueError("Path traversal detected")
    return requested
```

## Rate Limiting

### Flask Example
```python
from flask_limiter import Limiter

limiter = Limiter(app, default_limits=["100 per hour"])

@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    # Authentication logic
    pass
```

## CORS Configuration

### Secure CORS (Flask)
```python
from flask_cors import CORS

CORS(app, origins=["https://myapp.example.com"],
     methods=["GET", "POST"],
     allow_headers=["Content-Type", "Authorization"],
     supports_credentials=True)
```

### Insecure CORS (AVOID)
```python
# NEVER do this in production:
CORS(app, origins="*", supports_credentials=True)
```
