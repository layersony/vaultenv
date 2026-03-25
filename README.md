# VaultEnv — Encrypted Secret Manager

A Flask app to securely store and manage `.env` files and sensitive secrets, grouped by project, with passphrase-based encryption. Secrets are stored in **MongoDB** (encrypted at rest).

## Setup

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure MongoDB

Set your MongoDB URI via environment variable before running:

```bash
# Local MongoDB
export MONGO_URI="mongodb://localhost:27017"

# MongoDB Atlas
export MONGO_URI="mongodb+srv://username:password@cluster.mongodb.net"

# Optional: change the database name (default: vaultenv)
export MONGO_DB="vaultenv"
```

### 3. Run
```bash
python app.py
# → open http://localhost:5000
```

---

## MongoDB Schema

Two collections are created automatically:

**`projects`**
```json
{ "name": "my-app", "description": "...", "created_at": "2024-..." }
```

**`secrets`**
```json
{
  "project":     "my-app",
  "key":         "DATABASE_URL",
  "encrypted":   "<base64 ciphertext>",
  "salt":        "<base64 random salt>",
  "phrase_hash": "<sha256 of passphrase>",
  "updated_at":  "2024-..."
}
```

Unique indexes are enforced on `projects.name` and `(secrets.project, secrets.key)`.

---

## Security Notes

- Each secret value is encrypted with **Fernet (AES-128-CBC)**
- The encryption key is derived from your passphrase using **PBKDF2 with 480,000 iterations** and a unique random salt
- Your passphrase is **never stored** — only a SHA-256 hash for verification
- Deleting a project cascades and removes all its secrets
- **There is no passphrase recovery** — if you forget it, encrypted values are unrecoverable