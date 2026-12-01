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

import os

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, jsonify, request

app = Flask(__name__)

# Fixed unknown key (in real challenge, this would be secret)
KEY = os.urandom(16)  # 128-bit key
FLAG = b"FLAG{3cb_m0d3_l34ks_l1k3_4_s13v3}"

def encrypt(plaintext: bytes) -> bytes:
    """ECB encryption oracle."""
    cipher = AES.new(KEY, AES.MODE_ECB)
    padded = pad(plaintext, AES.block_size)
    return cipher.encrypt(padded)

@app.route("/encrypt", methods=["POST"])
def encrypt_endpoint():
    data = request.get_json()
    if not data or "plaintext" not in data:
        return jsonify({"error": "Provide 'plaintext' as base64 string"}), 400
    
    import base64
    try:
        pt = base64.b64decode(data["plaintext"])
        ct = encrypt(pt)
        return jsonify({"ciphertext": base64.b64encode(ct).decode()})
    except Exception as e:  # noqa: BLE001 -- intentional catch-all for ECB oracle errors
        return jsonify({"error": str(e)}), 400

@app.route("/challenge")
def challenge():
    """Returns the encrypted flag (part of known structure)."""
    import base64
    # Simulate: user_data + FLAG + padding
    user_data = b"user_id=12345&role=user&data="
    ct = encrypt(user_data + FLAG)
    return jsonify({"ciphertext": base64.b64encode(ct).decode()})

@app.route("/")
def index():
    return jsonify({
        "message": "AES-128-ECB encryption oracle",
        "endpoints": {
            "POST /encrypt": '{"plaintext": "base64"} -> {"ciphertext": "base64"}',
            "GET /challenge": "Returns encrypted flag structure"
        },
        "hint": "ECB mode encrypts identical blocks identically. Use byte-at-a-time attack."
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)