import os
import hashlib
import secrets
from contextlib import contextmanager
from datetime import datetime, UTC
from flask import Flask, render_template, request, jsonify
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import psycopg2
import psycopg2.extras
import base64
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://localhost/vaultenv")


def get_conn():
    return psycopg2.connect(DATABASE_URL)


@contextmanager
def db():
    conn = get_conn()
    try:
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                yield cur
    finally:
        conn.close()


def init_db():
    with db() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS projects (
                name        TEXT PRIMARY KEY,
                description TEXT NOT NULL DEFAULT '',
                created_at  TEXT NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS secrets (
                project     TEXT NOT NULL REFERENCES projects(name) ON DELETE CASCADE,
                key         TEXT NOT NULL,
                encrypted   TEXT NOT NULL,
                salt        TEXT NOT NULL,
                phrase_hash TEXT NOT NULL,
                updated_at  TEXT NOT NULL,
                PRIMARY KEY (project, key)
            )
        """)


init_db()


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
    with db() as cur:
        cur.execute("SELECT name, description, created_at FROM projects")
        rows = cur.fetchall()
        result = []
        for row in rows:
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM secrets WHERE project = %s",
                (row["name"],),
            )
            count = cur.fetchone()["cnt"]
            result.append({**row, "key_count": count})
    return jsonify(result)

@app.route("/api/projects", methods=["POST"])
def create_project():
    body        = request.json or {}
    name        = body.get("name", "").strip()
    description = body.get("description", "").strip()
    if not name:
        return jsonify({"error": "Project name is required"}), 400
    try:
        with db() as cur:
            cur.execute(
                "INSERT INTO projects (name, description, created_at) VALUES (%s, %s, %s)",
                (name, description, datetime.now(UTC).isoformat()),
            )
    except psycopg2.errors.UniqueViolation:
        return jsonify({"error": "Project already exists"}), 409
    return jsonify({"success": True, "project": name})

@app.route("/api/projects/<project>/upload", methods=["POST"])
def upload_env(project):
    with db() as cur:
        cur.execute("SELECT name FROM projects WHERE name = %s", (project,))
        if not cur.fetchone():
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
    now = datetime.now(UTC).isoformat()
    with db() as cur:
        for key, value in pairs.items():
            enc = encrypt_value(value, phrase)
            cur.execute("""
                INSERT INTO secrets (project, key, encrypted, salt, phrase_hash, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (project, key) DO UPDATE SET
                    encrypted   = EXCLUDED.encrypted,
                    salt        = EXCLUDED.salt,
                    phrase_hash = EXCLUDED.phrase_hash,
                    updated_at  = EXCLUDED.updated_at
            """, (project, key, enc["encrypted"], enc["salt"], enc["phrase_hash"], now))
            keys_added.append(key)

        cur.execute("SELECT COUNT(*) AS cnt FROM secrets WHERE project = %s", (project,))
        total = cur.fetchone()["cnt"]

    return jsonify({"success": True, "keys_added": keys_added, "total_keys": total})

@app.route("/api/projects/<project>/secrets", methods=["POST"])
def get_secrets(project):
    with db() as cur:
        cur.execute("SELECT name FROM projects WHERE name = %s", (project,))
        if not cur.fetchone():
            return jsonify({"error": "Project not found"}), 404

        body   = request.json or {}
        phrase = body.get("phrase", "").strip()
        if not phrase:
            return jsonify({"error": "Passphrase is required"}), 400

        cur.execute(
            "SELECT key, encrypted, salt, phrase_hash FROM secrets WHERE project = %s",
            (project,),
        )
        docs = cur.fetchall()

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
    with db() as cur:
        cur.execute(
            "SELECT key, encrypted, salt, phrase_hash FROM secrets WHERE project = %s AND key = %s",
            (project, key),
        )
        doc = cur.fetchone()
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

        try:
            decrypt_value(doc, phrase)
        except Exception:
            return jsonify({"error": "Invalid passphrase"}), 403

        if new_key != key:
            cur.execute(
                "SELECT key FROM secrets WHERE project = %s AND key = %s",
                (project, new_key),
            )
            if cur.fetchone():
                return jsonify({"error": f"A secret named '{new_key}' already exists"}), 409

        enc = encrypt_value(new_value, phrase)
        now = datetime.now(UTC).isoformat()

        if new_key != key:
            cur.execute(
                "DELETE FROM secrets WHERE project = %s AND key = %s",
                (project, key),
            )
            cur.execute("""
                INSERT INTO secrets (project, key, encrypted, salt, phrase_hash, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (project, new_key, enc["encrypted"], enc["salt"], enc["phrase_hash"], now))
        else:
            cur.execute("""
                UPDATE secrets SET encrypted = %s, salt = %s, phrase_hash = %s, updated_at = %s
                WHERE project = %s AND key = %s
            """, (enc["encrypted"], enc["salt"], enc["phrase_hash"], now, project, key))

    return jsonify({"success": True, "key": new_key})

@app.route("/api/projects/<project>/secrets/<key>", methods=["DELETE"])
def delete_secret(project, key):
    with db() as cur:
        cur.execute(
            "SELECT key, encrypted, salt, phrase_hash FROM secrets WHERE project = %s AND key = %s",
            (project, key),
        )
        doc = cur.fetchone()
        if not doc:
            return jsonify({"error": "Key not found"}), 404

        body   = request.json or {}
        phrase = body.get("phrase", "").strip()
        try:
            decrypt_value(doc, phrase)
        except Exception:
            return jsonify({"error": "Invalid passphrase"}), 403

        cur.execute("DELETE FROM secrets WHERE project = %s AND key = %s", (project, key))

    return jsonify({"success": True})

@app.route("/api/projects/<project>", methods=["DELETE"])
def delete_project(project):
    with db() as cur:
        cur.execute("SELECT name FROM projects WHERE name = %s", (project,))
        if not cur.fetchone():
            return jsonify({"error": "Project not found"}), 404
        cur.execute("DELETE FROM projects WHERE name = %s", (project,))
    return jsonify({"success": True})

if __name__ == "__main__":
    app.run(debug=True)
