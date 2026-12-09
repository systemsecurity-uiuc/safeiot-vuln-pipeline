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

def mqtt_connect_packet(client_id="brokerwatch"):
    proto_name = b"\x00\x04MQTT"
    proto_level = b"\x04"
    connect_flags = b"\x02"
    keep_alive = b"\x00\x3c"
    payload = len(client_id).to_bytes(2, "big") + client_id.encode()
    variable_header = proto_name + proto_level + connect_flags + keep_alive
    remaining = variable_header + payload
    return b"\x10" + encode_remaining_length(len(remaining)) + remaining

def check_anonymous_access(host, port):
    try:
        s = socket.create_connection((host, port), timeout=5)
        s.sendall(mqtt_connect_packet())
        connack = s.recv(4)
        s.close()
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

CHECKS = [check_anonymous_access]

def run_all_checks(host, port):
    return [check(host, port) for check in CHECKS]
