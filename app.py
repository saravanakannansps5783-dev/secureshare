
from flask import Flask, request, send_file, render_template_string
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import os
import io

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

PAGE = """
<h1>SecureShare</h1>
<h3>Secure File Encryption System</h3>

<h2>Encrypt File</h2>
<form action="/encrypt" method="POST" enctype="multipart/form-data">
    <input type="file" name="file" required>
    <input type="password" name="password" placeholder="Password" required>
    <button type="submit">Encrypt File</button>
</form>

<hr>

<h2>Decrypt File</h2>
<form action="/decrypt" method="POST" enctype="multipart/form-data">
    <input type="file" name="file" required>
    <input type="password" name="password" placeholder="Password" required>
    <button type="submit">Decrypt File</button>
</form>
"""

def make_key(password, salt):
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1
    )
    return kdf.derive(password.encode())

@app.route("/")
def home():
    return render_template_string(PAGE)

@app.route("/encrypt", methods=["POST"])
def encrypt_file():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")

    if not uploaded or not password:
        return "File and password are required."

    data = uploaded.read()

    salt = os.urandom(16)
    nonce = os.urandom(12)

    key = make_key(password, salt)
    aes = AESGCM(key)

    encrypted = aes.encrypt(nonce, data, None)

    result = b"SS01" + salt + nonce + encrypted

    return send_file(
        io.BytesIO(result),
        as_attachment=True,
        download_name="encrypted_file.bin"
    )

@app.route("/decrypt", methods=["POST"])
def decrypt_file():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")

    if not uploaded or not password:
        return "File and password are required."

    data = uploaded.read()

    try:
        if len(data) < 32 or data[:4] != b"SS01":
            return "Invalid encrypted file."

        salt = data[4:20]
        nonce = data[20:32]
        encrypted = data[32:]

        key = make_key(password, salt)
        aes = AESGCM(key)

        original = aes.decrypt(nonce, encrypted, None)

        return send_file(
            io.BytesIO(original),
            as_attachment=True,
            download_name="decrypted_file"
        )

    except Exception:
        return "Decryption failed. Check your password or file."

if __name__ == "__main__":
    app.run(debug=False)
