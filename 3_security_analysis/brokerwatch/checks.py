import socket

def encode_remaining_length(n):
    out = b""
    while True:
        byte = n % 128
        n //= 128
        if n > 0:
            byte |= 0x80
        out += bytes([byte])
        if n == 0:
            break
    return out

def mqtt_str(s):
    b = s.encode()
    return len(b).to_bytes(2, "big") + b

def mqtt_connect_packet(client_id="brokerwatch", username=None, password=None):
    proto_name = b"\x00\x04MQTT"
    proto_level = b"\x04"
    flags = 0x02  # clean session
    if username is not None:
        flags |= 0x80
    if password is not None:
        flags |= 0x40
    keep_alive = b"\x00\x3c"
    payload = mqtt_str(client_id)
    if username is not None:
        payload += mqtt_str(username)
    if password is not None:
        payload += mqtt_str(password)
    variable_header = proto_name + proto_level + bytes([flags]) + keep_alive
    remaining = variable_header + payload
    return b"\x10" + encode_remaining_length(len(remaining)) + remaining

def _connect_attempt(host, port, username=None, password=None):
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(mqtt_connect_packet(username=username, password=password))
    connack = s.recv(4)
    s.close()
    return connack

def check_anonymous_access(host, port):
    try:
        connack = _connect_attempt(host, port)
        if len(connack) >= 4 and connack[3] == 0x00:
            return {
                "id": "anon-access",
                "name": "Anonymous access",
                "result": "FAIL",
                "evidence": f"CONNACK code 0 (accepted), raw {connack.hex()}",
            }
        code = connack[3] if len(connack) >= 4 else None
        return {
            "id": "anon-access",
            "name": "Anonymous access",
            "result": "PASS",
            "evidence": f"CONNACK code {code} (rejected)",
        }
    except Exception as e:
        return {"id": "anon-access", "name": "Anonymous access", "result": "ERROR", "evidence": str(e)}

DEFAULT_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", ""),
    ("user", "user"),
    ("mqtt", "mqtt"),
    ("test", "test"),
]

def check_default_credentials(host, port):
    try:
        for username, password in DEFAULT_CREDENTIALS:
            connack = _connect_attempt(host, port, username=username, password=password)
            if len(connack) >= 4 and connack[3] == 0x00:
                return {
                    "id": "default-creds",
                    "name": "Default credentials",
                    "result": "FAIL",
                    "evidence": f"Accepted {username}:{password} (CONNACK code 0, raw {connack.hex()})",
                }
        return {
            "id": "default-creds",
            "name": "Default credentials",
            "result": "PASS",
            "evidence": f"All {len(DEFAULT_CREDENTIALS)} common default credential pairs rejected",
        }
    except Exception as e:
        return {"id": "default-creds", "name": "Default credentials", "result": "ERROR", "evidence": str(e)}

CHECKS = [check_anonymous_access, check_default_credentials]

def run_all_checks(host, port):
    return [check(host, port) for check in CHECKS]
