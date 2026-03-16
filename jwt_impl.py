import hashlib, hmac, json, base64, time
def b64url_encode(data):
    if isinstance(data, str): data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def b64url_decode(s):
    s += "=" * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)
def create_jwt(payload, secret, algorithm="HS256"):
    header = {"alg": algorithm, "typ": "JWT"}
    header_b64 = b64url_encode(json.dumps(header))
    payload_b64 = b64url_encode(json.dumps(payload))
    message = f"{header_b64}.{payload_b64}"
    sig = hmac.new(secret.encode(), message.encode(), hashlib.sha256).digest()
    sig_b64 = b64url_encode(sig)
    return f"{message}.{sig_b64}"
def verify_jwt(token, secret):
    parts = token.split(".")
    if len(parts) != 3: return None
    message = f"{parts[0]}.{parts[1]}"
    expected_sig = hmac.new(secret.encode(), message.encode(), hashlib.sha256).digest()
    actual_sig = b64url_decode(parts[2])
    if not hmac.compare_digest(expected_sig, actual_sig): return None
    payload = json.loads(b64url_decode(parts[1]))
    if "exp" in payload and payload["exp"] < time.time(): return None
    return payload
def demo():
    secret = "my-secret-key"
    payload = {"sub": "user123", "name": "Test User", "iat": int(time.time()), "exp": int(time.time()) + 3600}
    token = create_jwt(payload, secret)
    print(f"Token: {token[:50]}...")
    verified = verify_jwt(token, secret)
    print(f"Verified: {verified}")
    print(f"Tampered: {verify_jwt(token + 'x', secret)}")
if __name__ == "__main__": demo()
