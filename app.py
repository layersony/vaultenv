import os
import hashlib
import secrets
from datetime import datetime, UTC
from flask import Flask, render_template, request, jsonify
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from pymongo import MongoClient, ASCENDING
from pymongo.errors import DuplicateKeyError
import base64
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
DB_NAME   = os.getenv("MONGO_DB", "vaultenv")

client = MongoClient(MONGO_URI)
db     = client[DB_NAME]

# Collections
projects_col = db["projects"]
secrets_col  = db["secrets"]

# Indexes
projects_col.create_index("name", unique=True)
secrets_col.create_index([("project", ASCENDING), ("key", ASCENDING)], unique=True)


# ---------------------------------------------------------------------------
# Crypto helpers
# ---------------------------------------------------------------------------

def derive_key(phrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    return base64.urlsafe_b64encode(kdf.derive(phrase.encode()))

def encrypt_value(value: str, phrase: str) -> dict:
    salt      = os.urandom(16)
    key       = derive_key(phrase, salt)
    f         = Fernet(key)
    encrypted = f.encrypt(value.encode())
    return {
        "encrypted":   base64.b64encode(encrypted).decode(),
        "salt":        base64.b64encode(salt).decode(),
        "phrase_hash": hashlib.sha256(phrase.encode()).hexdigest(),
    }

def decrypt_value(stored: dict, phrase: str) -> str:
    if hashlib.sha256(phrase.encode()).hexdigest() != stored["phrase_hash"]:
        raise ValueError("Invalid passphrase")
    salt      = base64.b64decode(stored["salt"])
    key       = derive_key(phrase, salt)
    f         = Fernet(key)
    encrypted = base64.b64decode(stored["encrypted"])
    return f.decrypt(encrypted).decode()

def parse_env_content(content: str) -> dict:
    result = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, _, v = line.partition("=")
            result[k.strip()] = v.strip()
    return result

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/projects", methods=["GET"])
def get_projects():
    docs = list(projects_col.find({}, {"_id": 0}))
    for doc in docs:
        doc["key_count"] = secrets_col.count_documents({"project": doc["name"]})
    return jsonify(docs)

@app.route("/api/projects", methods=["POST"])
def create_project():
    body        = request.json or {}
    name        = body.get("name", "").strip()
    description = body.get("description", "").strip()
    if not name:
        return jsonify({"error": "Project name is required"}), 400
    try:
        projects_col.insert_one({
            "name":        name,
            "description": description,
            "created_at":  datetime.now(UTC).isoformat(),
        })
    except DuplicateKeyError:
        return jsonify({"error": "Project already exists"}), 409
    return jsonify({"success": True, "project": name})

@app.route("/api/projects/<project>/upload", methods=["POST"])
def upload_env(project):
    if not projects_col.find_one({"name": project}):
        return jsonify({"error": "Project not found"}), 404

    phrase = request.form.get("phrase", "").strip()
    if not phrase or len(phrase) < 6:
        return jsonify({"error": "Passphrase must be at least 6 characters"}), 400

    if "file" in request.files and request.files["file"].filename:
        env_content = request.files["file"].read().decode("utf-8", errors="replace")
    elif request.form.get("raw_content"):
        env_content = request.form.get("raw_content")
    else:
        return jsonify({"error": "No .env content provided"}), 400

    pairs = parse_env_content(env_content)
    if not pairs:
        return jsonify({"error": "No valid KEY=value pairs found"}), 400

    keys_added = []
    for key, value in pairs.items():
        enc = encrypt_value(value, phrase)
        secrets_col.update_one(
            {"project": project, "key": key},
            {"$set": {
                "project":     project,
                "key":         key,
                "encrypted":   enc["encrypted"],
                "salt":        enc["salt"],
                "phrase_hash": enc["phrase_hash"],
                "updated_at":  datetime.now(UTC).isoformat(),
            }},
            upsert=True,
        )
        keys_added.append(key)

    total = secrets_col.count_documents({"project": project})
    return jsonify({"success": True, "keys_added": keys_added, "total_keys": total})

@app.route("/api/projects/<project>/secrets", methods=["POST"])
def get_secrets(project):
    if not projects_col.find_one({"name": project}):
        return jsonify({"error": "Project not found"}), 404

    body   = request.json or {}
    phrase = body.get("phrase", "").strip()
    if not phrase:
        return jsonify({"error": "Passphrase is required"}), 400

    docs = list(secrets_col.find({"project": project}, {"_id": 0}))
    if not docs:
        return jsonify({"secrets": {}, "message": "No secrets stored yet"})

    decrypted   = {}
    failed_keys = []
    for doc in docs:
        try:
            decrypted[doc["key"]] = decrypt_value(doc, phrase)
        except Exception:
            failed_keys.append(doc["key"])

    if failed_keys and not decrypted:
        return jsonify({"error": "Invalid passphrase"}), 403

    return jsonify({"secrets": decrypted, "failed_keys": failed_keys})

@app.route("/api/projects/<project>/secrets/<key>", methods=["PATCH"])
def edit_secret(project, key):
    """Update a secret's value and/or rename its key.
    Body: { phrase, new_value, new_key (optional) }
    The phrase must decrypt the existing secret (auth check) and is reused
    to re-encrypt the new value — passphrase stays the same.
    """
    doc = secrets_col.find_one({"project": project, "key": key})
    if not doc:
        return jsonify({"error": "Key not found"}), 404

    body      = request.json or {}
    phrase    = body.get("phrase", "").strip()
    new_value = body.get("new_value", "").strip()
    new_key   = body.get("new_key", key).strip().upper()

    if not phrase:
        return jsonify({"error": "Passphrase is required"}), 400
    if not new_value:
        return jsonify({"error": "New value is required"}), 400

    # Verify the passphrase against the existing secret
    try:
        decrypt_value(doc, phrase)
    except Exception:
        return jsonify({"error": "Invalid passphrase"}), 403

    # If renaming, make sure the new key doesn't already exist (unless same)
    if new_key != key and secrets_col.find_one({"project": project, "key": new_key}):
        return jsonify({"error": f"A secret named '{new_key}' already exists"}), 409

    enc = encrypt_value(new_value, phrase)
    now = datetime.now(UTC).isoformat()

    if new_key != key:
        # Delete old doc and insert under new key
        secrets_col.delete_one({"project": project, "key": key})
        secrets_col.insert_one({
            "project":     project,
            "key":         new_key,
            "encrypted":   enc["encrypted"],
            "salt":        enc["salt"],
            "phrase_hash": enc["phrase_hash"],
            "updated_at":  now,
        })
    else:
        secrets_col.update_one(
            {"project": project, "key": key},
            {"$set": {
                "encrypted":   enc["encrypted"],
                "salt":        enc["salt"],
                "phrase_hash": enc["phrase_hash"],
                "updated_at":  now,
            }},
        )

    return jsonify({"success": True, "key": new_key})

@app.route("/api/projects/<project>/secrets/<key>", methods=["DELETE"])
def delete_secret(project, key):
    doc = secrets_col.find_one({"project": project, "key": key})
    if not doc:
        return jsonify({"error": "Key not found"}), 404

    body   = request.json or {}
    phrase = body.get("phrase", "").strip()
    try:
        decrypt_value(doc, phrase)
    except Exception:
        return jsonify({"error": "Invalid passphrase"}), 403

    secrets_col.delete_one({"project": project, "key": key})
    return jsonify({"success": True})

@app.route("/api/projects/<project>", methods=["DELETE"])
def delete_project(project):
    if not projects_col.find_one({"name": project}):
        return jsonify({"error": "Project not found"}), 404
    projects_col.delete_one({"name": project})
    secrets_col.delete_many({"project": project})
    return jsonify({"success": True})

if __name__ == "__main__":
    app.run(debug=True)