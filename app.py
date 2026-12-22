import re
import os
import uuid
import time
import json
import random
import socket
import binascii
from datetime import datetime, timezone

import gevent.monkey
gevent.monkey.patch_all()

from flask import Flask, request, make_response
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import requests
import urllib3
from google.protobuf.internal.decoder import _DecodeVarint, _DecodeVarint32

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
try:
    import urllib3.util.connection as _u3_conn
    _u3_conn.allowed_gai_family = lambda: socket.AF_INET
except Exception:
    pass

try:
    import jwt as pyjwt
    HAS_JWT = True
except ImportError:
    HAS_JWT = False

# ====== PRETTY PRINT JSON ======
try:
    import orjson
    def _jsonify(data, status=200):
        return make_response(
            orjson.dumps(data, option=orjson.OPT_INDENT_2),
            status,
            {'Content-Type': 'application/json'}
        )
except ImportError:
    def _jsonify(data, status=200):
        return make_response(
            json.dumps(data, indent=2, ensure_ascii=False),
            status,
            {'Content-Type': 'application/json'}
        )

app = Flask(__name__)

# ====== GLOBAL SESSION ======
session = requests.Session()
adapter = requests.adapters.HTTPAdapter(
    pool_connections=100, pool_maxsize=100, max_retries=0, pool_block=False
)
session.mount('https://', adapter)
session.mount('http://', adapter)

# ====== AES KEYS (BIO & OB56 LOGIN) ======
AES_KEY = b'Yg&tc%DEuh6%Zc^8'
AES_IV  = b'6oyZDr22E3ychjM%'

OB56_AES_KEY = b"4>!?DMF*4U+:T$.4"
OB56_AES_IV = b"tru1*eN!tIC.b}j~"
OB56_CLIENT_SECRET = os.environ.get(
    "FF_CLIENT_SECRET",
    "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
)
OB56_GAME_VERSION = os.environ.get("CLIENT_VERSION", "1.135.3")
OB56_GAME_VERSION_CODE = os.environ.get("CLIENT_VERSION_CODE", "2019121489")
OB56_VERCFG_SIGN = os.environ.get("FF_VERCFG_SIGN", "1.d730388340c30660")

OB56_FIELD_22 = bytes.fromhex(
    "474752450101010074020000a1c032da9739fca9d42675b36ae2d8bb1eb62363db9e9aacf5e31b69bba429f196af2a8d"
    "07fc613241718f7b614109fa3ad737f74ed07d8102719606abe4a08b9535b4edebc820f32a71b5ec6c13691b95ff26dc"
    "3fc04c7b56961743ba398580cc82fe653005f417a05814f4d9a724a4b0c88954c141c765de7ee4833cf72db56cb65b04"
    "1440fbc85cb901eb6a8c391989645e18233d40eb488411d71cda9af027b9746d05a8d4eafa737db9dd4a876eee8ccb5a"
    "7d76ae9ac3c786a2e601bc0ebd50696a34b3b0e0e6ba74b4608cd73b3a513acda9eddc05d23dad74b4840d99e1c7abb7"
    "d880c1519806124ba63aeda42a5658e45b7311d5a7d0e1d1e17c95bb83c9f23c6d5ffa32ef2aa1314084727fff95704f"
    "5194e2f79cd02c5dd5407a31fade65f53246d7f1f2672ebad8ecbd5cef2f55358f20307b80642f2b694bb34bb51a3eeb"
    "f615f9e0dc8157f15adea4fb1187daeaf11141c5f4299bdfebf5da802ffcaa2d2c1dcda0ecba2af2fb95a03a93a60189"
    "508f1d55a3e8759fc12f1589a40be776f941250127a3a4c50cfb3c5272201181c615a479ff73b269f4d0ad427ec9579fe"
    "c714ce46821db1285f3aa6c4ac08c18d209dd1db665c497f24926fb63ffc299236bc12b8b0a8eec7b02fa1bd2a0d163b"
    "52520706a96aeda5b715144ad6f43760ac1b8e64d5513c4eb0a7beb8f1fc45acc92a8f7cee77fee3e3411a94fb81921a"
    "b347a61284d2031899677a0efe11a4fa40a46e53ff3d9e1e333de215eeaab16d8f16885c45f1a11cf28d4fe3d08f58d3"
    "4a0a326bb9bc4374fc5ebf3f8df781630b04d106791397c26a37f891aeb1722b72c3c21789f0753d63d508b2705d62a4b"
    "5671aefae8e902c041dea04bdbf71523a85bbbb3798e162133017d4751665cd1f6f3959dd5d48d7873541b8c0ade5731"
    "e94b8177f6b089"
)
OB56_FIELD_102 = bytes.fromhex("4a521717585a5f0848530e170e58110d173a5d0508545c730914076a1507525b436b5a0162")

# ====== VERSION & URLs (OB56) ======
OB_VERSION = os.environ.get("OB_VERSION", "OB56")
CLIENT_VERSION = OB56_GAME_VERSION
FREEFIRE_VERSION = OB_VERSION

LOGIN_URL = os.environ.get("FF_LOGIN_URL", "https://loginbp.ppmainecoonghj.com")
MAJOR_LOGIN_URL = LOGIN_URL.rstrip("/") + "/MajorLogin"
OAUTH_URL = os.environ.get("FF_OAUTH_URL", "https://100067.connect.garena.com/oauth/guest/token/grant")
INSPECT_URL = os.environ.get("FF_INSPECT_URL", "https://100067.connect.garena.com/oauth/token/inspect")
FREEFIRE_UPDATE_URL = os.environ.get(
    "FF_UPDATE_URL",
    "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"
)

# ====== PROTOBUF HELPERS ======
def encode_varint(value):
    out = []
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)

def build_payload_from_dict(fields_dict):
    payload = b''
    for key, value in sorted(fields_dict.items(), key=lambda kv: int(kv[0])):
        field_num = int(key)
        if value is None:
            continue
        if isinstance(value, bool):
            payload += encode_varint((field_num << 3) | 0) + encode_varint(1 if value else 0)
        elif isinstance(value, int):
            payload += encode_varint((field_num << 3) | 0) + encode_varint(value)
        elif isinstance(value, str):
            data = value.encode('utf-8')
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(data)) + data
        elif isinstance(value, bytes):
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(value)) + value
        elif isinstance(value, dict):
            sub = build_payload_from_dict(value)
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(sub)) + sub
        else:
            raise TypeError(f"Unsupported type for field {field_num}")
    return payload

def decode_protobuf(data):
    pos = 0
    length = len(data)
    fields = {}
    while pos < length:
        key, pos = _DecodeVarint(data, pos)
        field_number = key >> 3
        wire_type = key & 7
        if wire_type == 0:
            value, pos = _DecodeVarint(data, pos)
        elif wire_type == 2:
            size, pos = _DecodeVarint32(data, pos)
            if size is None or pos + size > length:
                break
            raw = data[pos:pos + size]
            pos += size
            try:
                value = decode_protobuf(raw)
            except Exception:
                value = raw
        elif wire_type == 5:
            if pos + 4 > length:
                break
            value = int.from_bytes(data[pos:pos + 4], 'little')
            pos += 4
        elif wire_type == 1:
            if pos + 8 > length:
                break
            value = int.from_bytes(data[pos:pos + 8], 'little')
            pos += 8
        else:
            break
        if field_number in fields:
            if not isinstance(fields[field_number], list):
                fields[field_number] = [fields[field_number]]
            fields[field_number].append(value)
        else:
            fields[field_number] = value
    return fields

def _extract_str_field(decoded, field_num):
    if not isinstance(decoded, dict):
        return None
    val = decoded.get(field_num)
    if isinstance(val, list) and val:
        val = val[0]
    if isinstance(val, bytes):
        try:
            val = val.decode('utf-8', errors='replace')
        except Exception:
            return None
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None

def build_major_login_payload(open_id, access_token, platform="4", region="ME"):
    plat_str = str(platform or "4")
    plat_int = int(plat_str) if plat_str.isdigit() else 4
    reg_upper = (region or "ME").upper()
    device_id = f"Google|{uuid.uuid4()}"
    client_ip = random.choice(["178.130.120.15", "82.167.12.33", "103.145.210.140"])
    fields = {
        3: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        4: "free fire",
        5: 1 if plat_str in ("1", "4") else plat_int,
        7: OB56_GAME_VERSION,
        8: "Android OS 14 / API-34 (UP1A.231005.007/E135FXXSEEZE2)",
        9: "Handheld",
        10: "airtel",
        11: "CarrierDataNetwork",
        12: 1672,
        13: 750,
        14: "338",
        15: "ARMv7 VFPv3 NEON | 2002 | 8",
        16: 3702,
        17: "Mali-G52",
        18: "OpenGL ES 3.2 v1.r38p1-01bet0-mbs2v41_0.6d20ec041e51b2f2d25dfc265586ebe8",
        19: device_id,
        20: client_ip,
        21: "ar" if reg_upper == "ME" else "en",
        22: str(open_id),
        23: plat_str,
        24: "Handheld",
        25: "samsung SM-E135F",
        26: reg_upper,
        29: str(access_token),
        30: 1,
        41: "airtel",
        42: "Cellular",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 52037, 61: 5355, 62: 3723, 63: 3, 64: 5483, 65: 52037, 66: 5483, 67: 52037,
        73: 1,
        74: "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64",
        76: 1,
        77: "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk",
        78: 3, 79: 2, 81: "64",
        83: OB56_GAME_VERSION_CODE,
        85: 3, 86: "OpenGLES2", 87: 8191, 88: plat_int,
        90: "Riyadh", 91: "A", 92: random.randint(8000, 18000), 93: "android",
        94: "KqsHT3Yeqo3RLRl8efNiL3aL/1SHwlSrtK0DwNAqdkNBQz70TeVy+icaIwuR3UK4b65Uf3IG5xBFEv0uu+jQZI+rOYCmNCsXjJT4QcZaYgoaaUGG",
        95: 111107,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1, 98: 1, 99: plat_str, 100: plat_str,
        102: OB56_FIELD_102,
        104: 53792, 105: 1,
        106: "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        107: OB56_VERCFG_SIGN,
        108: OB56_FIELD_22,
    }
    return build_payload_from_dict(fields)

def encrypt_message(plaintext: bytes) -> bytes:
    cipher = AES.new(OB56_AES_KEY, AES.MODE_CBC, OB56_AES_IV)
    return cipher.encrypt(pad(plaintext, AES.block_size))

# ====== OAUTH GUEST LOGIN ======
OAUTH_HEADERS = {
    "User-Agent": "GarenaMSDK/5.5.0P1(SM-G998B;Android 13;en-US;USA;)",
    "Content-Type": "application/x-www-form-urlencoded",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "close"
}
OAUTH_PAYLOAD_TEMPLATE = {
    "response_type": "token",
    "client_type": "2",
    "client_secret": OB56_CLIENT_SECRET,
    "client_id": "100067",
    "grant_type": "guest"
}

def perform_guest_login(uid, password):
    payload = OAUTH_PAYLOAD_TEMPLATE.copy()
    payload["uid"] = uid
    payload["password"] = password
    try:
        r = session.post(OAUTH_URL, data=payload, headers=OAUTH_HEADERS, timeout=10, verify=False)
        if r.status_code != 200:
            return None, None
        j = r.json()
        data = j.get("data") if isinstance(j.get("data"), dict) else j
        return data.get("access_token"), data.get("open_id")
    except Exception:
        return None, None

# ====== ACCESS TOKEN -> OPEN_ID ======
def inspect_access_token(access_token):
    inspect_url = f"{INSPECT_URL}?token={access_token}"
    try:
        r = session.get(inspect_url, timeout=10, verify=False)
        if r.status_code != 200:
            return None, f"Inspect HTTP {r.status_code}: {r.text[:200]}"
        data = r.json()
        open_id = data.get("open_id")
        if not open_id:
            return None, f"open_id not found in inspect response: {data}"
        return open_id, None
    except requests.RequestException as e:
        return None, f"Inspect request error: {e}"
    except ValueError:
        return None, "Inspect invalid JSON"

# ====== MAJOR LOGIN (OB56) ======
MAJORLOGIN_HEADERS = {
    "Host": "loginbp.ppmainecoonghj.com",
    "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
    "Accept": "*/*",
    "Accept-Encoding": "deflate, gzip",
    "X-Ga-Sv": str(int(time.time())),
    "Authorization": "Bearer ",
    "X-Ga": "v1 1",
    "ReleaseVersion": OB_VERSION,
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Unity-Version": "2018.4.12f1"
}

def perform_major_login_with_server(access_token, open_id, platform="4", region="ME"):
    if not access_token or not str(access_token).strip():
        return None, None
    plain = build_major_login_payload(open_id, access_token, platform=platform, region=region)
    encrypted = encrypt_message(plain)
    headers = MAJORLOGIN_HEADERS.copy()
    headers["Authorization"] = f"Bearer {str(access_token).strip()}"
    headers["ReleaseVersion"] = OB_VERSION
    url = MAJOR_LOGIN_URL

    for attempt in range(3):
        try:
            headers["X-Ga-Sv"] = str(int(time.time()))
            r = session.post(url, data=encrypted, headers=headers, verify=False, timeout=15)
            if r.status_code == 200 and len(r.content) >= 20:
                best, best_score = None, -1
                for off in (0, 64, 48, 32, 80, 16, 128, 8, 96, 60, 56, 40, 24, 20, 12, 4):
                    if off >= len(r.content):
                        continue
                    try:
                        cand = decode_protobuf(r.content[off:])
                    except Exception:
                        continue
                    if not isinstance(cand, dict) or not cand:
                        continue
                    has_jwt = _extract_str_field(cand, 8) is not None
                    has_url = _extract_str_field(cand, 10) is not None
                    score = len(cand) + (100 if has_jwt else 0) + (50 if has_url else 0)
                    if score > best_score:
                        best, best_score = cand, score
                    if has_jwt and has_url:
                        break
                jwt_token = _extract_str_field(best, 8)
                if jwt_token and jwt_token.startswith("eyJ"):
                    server_url = _extract_str_field(best, 10)
                    if server_url:
                        server_url = server_url.rstrip("/")
                    return jwt_token, server_url
            time.sleep(1)
        except Exception:
            time.sleep(1)
    return None, None

def perform_major_login(access_token, open_id, platform="4", region="ME"):
    jwt_token, _ = perform_major_login_with_server(access_token, open_id, platform=platform, region=region)
    return jwt_token

# ====== BIO UPLOAD ======
BIO_HEADERS = {
    "Expect": "100-continue",
    "X-Unity-Version": "2018.4.11f1",
    "X-GA": "v1 1",
    "ReleaseVersion": FREEFIRE_VERSION,
    "Content-Type": "application/x-www-form-urlencoded",
    "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F Build/RP1A.200720.012)",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "gzip",
}

def encrypt_bio_data(data_bytes):
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    padded = pad(data_bytes, AES.block_size)
    return cipher.encrypt(padded)

def upload_bio_request(jwt_token, bio_text, server_base_url=None):
    try:
        fields = {
            2: 17,
            5: {},
            6: {},
            8: bio_text,
            9: 1,
            11: {},
            12: {}
        }
        data_bytes = build_payload_from_dict(fields)
        encrypted = encrypt_bio_data(data_bytes)
        headers = BIO_HEADERS.copy()
        headers["Authorization"] = f"Bearer {jwt_token}"
        target_url = (
            f"{server_base_url.rstrip('/')}/UpdateSocialBasicInfo"
            if server_base_url else FREEFIRE_UPDATE_URL
        )
        resp = session.post(target_url, headers=headers, data=encrypted, timeout=20, verify=False)
        status_text = "success" if resp.status_code == 200 else "failed"
        raw_hex = binascii.hexlify(resp.content).decode('utf-8')
        return {
            "status": status_text,
            "code": resp.status_code,
            "server_response": raw_hex
        }
    except Exception as e:
        return {"status": "failed", "code": 500, "server_response": str(e)}

def decode_jwt_info(token):
    if not HAS_JWT:
        return None, None, None, None
    try:
        decoded = pyjwt.decode(token, options={"verify_signature": False})
        name = decoded.get("nickname")
        region = decoded.get("lock_region")
        uid = decoded.get("account_id")
        platform_raw = decoded.get("external_type")
        try:
            platform = int(platform_raw) if platform_raw is not None else None
        except (TypeError, ValueError):
            platform = platform_raw
        return uid, name, region, platform
    except Exception:
        return None, None, None, None

# ====== WEB UI (HTML FRONTEND) ======
HTML_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Free Fire Bio Changer (OB56)</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }
        body { background: #0f0f0f; color: #fff; display: flex; justify-content: center; align-items: center; min-height: 100vh; padding: 20px; }
        .container { background: #1a1a1a; border-radius: 15px; padding: 30px; width: 100%; max-width: 450px; box-shadow: 0 10px 30px rgba(0,0,0,0.7); border: 1px solid #333; }
        h1 { text-align: center; margin-bottom: 20px; color: #ff4757; font-size: 24px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-size: 14px; color: #aaa; }
        input, select { width: 100%; padding: 12px; background: #2a2a2a; border: 1px solid #444; border-radius: 8px; color: #fff; font-size: 14px; outline: none; transition: 0.3s; }
        input:focus, select:focus { border-color: #ff4757; }
        button { width: 100%; padding: 14px; background: #ff4757; color: #fff; border: none; border-radius: 8px; font-size: 16px; font-weight: bold; cursor: pointer; margin-top: 10px; transition: 0.3s; }
        button:hover { background: #e0404f; }
        button:disabled { background: #555; cursor: not-allowed; }
        .result { margin-top: 20px; padding: 15px; background: #111; border-radius: 8px; border: 1px solid #333; display: none; overflow-x: auto; }
        .result pre { font-size: 12px; color: #0f0; white-space: pre-wrap; word-wrap: break-word; }
        .hidden { display: none; }
        .credit { text-align: center; margin-top: 20px; font-size: 12px; color: #666; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Free Fire Bio Changer (OB56)</h1>
        <form id="bioForm">
            <div class="form-group">
                <label>Login Method</label>
                <select id="method" onchange="toggleFields()">
                    <option value="uid">UID & Password</option>
                    <option value="access">Access Token</option>
                    <option value="jwt">Direct JWT</option>
                </select>
            </div>

            <div class="form-group">
                <label>New Bio</label>
                <input type="text" id="bio" placeholder="Enter new bio..." required>
            </div>

            <div id="uidFields">
                <div class="form-group">
                    <label>UID</label>
                    <input type="text" id="uid" placeholder="Enter UID">
                </div>
                <div class="form-group">
                    <label>Password</label>
                    <input type="password" id="pass" placeholder="Enter Password">
                </div>
            </div>

            <div id="accessFields" class="hidden">
                <div class="form-group">
                    <label>Access Token</label>
                    <input type="text" id="access_token" placeholder="Enter Access Token">
                </div>
            </div>

            <div id="jwtFields" class="hidden">
                <div class="form-group">
                    <label>JWT Token</label>
                    <input type="text" id="jwt" placeholder="Enter JWT Token">
                </div>
            </div>

            <button type="submit" id="submitBtn">Upload Bio</button>
        </form>

        <div class="result" id="result">
            <pre id="resultText"></pre>
        </div>

        <div class="credit">Credit: @Itz_Jahid_X | Telegram: @Jahid_x_Empire</div>
    </div>

    <script>
        function toggleFields() {
            const method = document.getElementById('method').value;
            document.getElementById('uidFields').classList.toggle('hidden', method !== 'uid');
            document.getElementById('accessFields').classList.toggle('hidden', method !== 'access');
            document.getElementById('jwtFields').classList.toggle('hidden', method !== 'jwt');
        }

        document.getElementById('bioForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            const btn = document.getElementById('submitBtn');
            const resultDiv = document.getElementById('result');
            const resultText = document.getElementById('resultText');

            btn.disabled = true;
            btn.textContent = 'Processing...';
            resultDiv.style.display = 'none';

            const formData = new FormData();
            formData.append('bio', document.getElementById('bio').value);
            const method = document.getElementById('method').value;

            if (method === 'uid') {
                formData.append('uid', document.getElementById('uid').value);
                formData.append('pass', document.getElementById('pass').value);
            } else if (method === 'access') {
                formData.append('access_token', document.getElementById('access_token').value);
            } else if (method === 'jwt') {
                formData.append('jwt', document.getElementById('jwt').value);
            }

            try {
                const response = await fetch('/bio', {
                    method: 'POST',
                    body: formData
                });
                const data = await response.json();
                resultText.textContent = JSON.stringify(data, null, 2);
                resultDiv.style.display = 'block';

                if (data.status === 'success') {
                    resultText.style.color = '#0f0';
                } else {
                    resultText.style.color = '#f00';
                }
            } catch (err) {
                resultText.textContent = 'Error: ' + err.message;
                resultDiv.style.display = 'block';
                resultText.style.color = '#f00';
            } finally {
                btn.disabled = false;
                btn.textContent = 'Upload Bio';
            }
        });

        toggleFields();
    </script>
</body>
</html>
"""

@app.route("/", methods=["GET"])
def home():
    return HTML_PAGE

@app.route("/bio", methods=["GET", "POST"])
def combined_bio_upload():
    bio = request.args.get("bio") or request.form.get("bio")
    jwt_token = request.args.get("jwt") or request.form.get("jwt")
    uid = request.args.get("uid") or request.form.get("uid")
    password = request.args.get("pass") or request.form.get("pass")
    access_token = (
        request.args.get("access")
        or request.form.get("access")
        or request.args.get("access_token")
        or request.form.get("access_token")
    )

    if not bio:
        return _jsonify({"status": "failed", "message": "Missing 'bio' parameter"}, 400)

    final_jwt = None
    login_method = "Direct JWT"
    final_open_id = None
    final_access_token = None
    final_uid = None
    final_name = None
    final_region = None
    final_server_url = None

    if jwt_token:
        final_jwt = jwt_token
        j_uid, j_name, j_region, _ = decode_jwt_info(jwt_token)
        final_uid, final_name, final_region = j_uid, j_name, j_region

    elif uid and password:
        login_method = "UID/Pass Login"
        acc_token, login_openid = perform_guest_login(uid, password)
        if acc_token and login_openid:
            final_access_token = acc_token
            final_open_id = login_openid
            final_jwt, final_server_url = perform_major_login_with_server(final_access_token, final_open_id)
            if final_jwt:
                j_uid, j_name, j_region, _ = decode_jwt_info(final_jwt)
                final_uid, final_name, final_region = j_uid, j_name, j_region
            else:
                return _jsonify({"status": "failed", "message": "JWT Generation Failed"}, 500)
        else:
            return _jsonify({"status": "failed", "message": "Guest Login Failed (Check UID/Pass)"}, 401)

    elif access_token:
        login_method = "Access Token Login"
        final_access_token = access_token

        final_open_id, err = inspect_access_token(access_token)
        if err or not final_open_id:
            return _jsonify({
                "status": "failed",
                "message": f"Invalid Access Token - {err or 'open_id not found'}"
            }, 400)

        final_jwt, final_server_url = perform_major_login_with_server(final_access_token, final_open_id)
        if final_jwt:
            j_uid, j_name, j_region, _ = decode_jwt_info(final_jwt)
            final_uid, final_name, final_region = j_uid, j_name, j_region
        else:
            return _jsonify({"status": "failed", "message": "JWT Generation Failed"}, 500)

    else:
        return _jsonify({"status": "failed", "message": "Provide JWT, or UID/Pass, or Access Token"}, 400)

    if not final_jwt:
        return _jsonify({"status": "failed", "message": "JWT Generation Failed"}, 500)

    result = upload_bio_request(final_jwt, bio, server_base_url=final_server_url)

    response_data = {
        "status": result["status"],
        "code": result["code"],
        "version": OB_VERSION,
        "bio": bio,
        "uid": str(final_uid) if final_uid else None,
        "name": final_name,
        "region": final_region,
        "login_method": login_method,
        "open_id": final_open_id,
        "access_token": final_access_token,
        "server_response": result.get("server_response", "N/A")
    }
    return _jsonify(response_data)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
