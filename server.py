import socket
import threading
import os
import datetime
import time
import json
import bcrypt

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.fernet import Fernet

HOST = " 172.20.16.1"
PORT = 55555

USERS_FILE = "users.json"
LOGFILE = "chat_history.txt"
DOWNLOADS_DIR = "server_uploads"
os.makedirs(DOWNLOADS_DIR, exist_ok=True)

# RSA keypair
server_rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
server_rsa_public = server_rsa_private.public_key()
server_public_pem = server_rsa_public.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

# ----------------- server state -----------------
LOCK = threading.Lock()
clients = {}            # nick -> socket
client_keys = {}        # nick -> Fernet
nick_to_room = {}       # nick -> room
rooms = {"default": set()}
typing_status = {}      # nick -> bool
user_db = {}            # username -> hashed_password
last_seen = {}          # nick -> timestamp

HEARTBEAT_TIMEOUT = 25
MONITOR_INTERVAL = 2

# ----------------- password helpers -----------------
def hash_password(pwd: str) -> str:
    return bcrypt.hashpw(pwd.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def check_password(pwd: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pwd.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False

# ----------------- persistence -----------------
def load_users():
    global user_db
    if os.path.exists(USERS_FILE):
        try:
            with open(USERS_FILE, "r", encoding="utf-8") as f:
                user_db = json.load(f)
        except Exception:
            user_db = {}
    else:
        user_db = {}

def save_users():
    try:
        with open(USERS_FILE, "w", encoding="utf-8") as f:
            json.dump(user_db, f, indent=2)
    except Exception as e:
        print("Failed to save users.json:", e)

# ----------------- logging -----------------
def log(msg):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    try:
        with open(LOGFILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass

# ----------------- network helpers -----------------
def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data

def send_encrypted_to(nick, payload_bytes):
    with LOCK:
        sock = clients.get(nick)
        fernet = client_keys.get(nick)
    if not sock or not fernet:
        return False
    try:
        token = fernet.encrypt(payload_bytes)
        header = f"ENCRYPTED::{len(token)}".ljust(256, " ").encode()
        sock.sendall(header)
        sock.sendall(token)
        return True
    except Exception as e:
        log(f"Failed to send to {nick}: {e}")
        return False

def broadcast_room(room, sender, payload_bytes):
    with LOCK:
        members = list(rooms.get(room, set()))
    for m in members:
        if m != sender:
            send_encrypted_to(m, payload_bytes)

def broadcast_rooms_list():
    with LOCK:
        rlist = sorted(rooms.keys())
        recipients = list(clients.keys())
    
    log(f"Broadcasting room list to {len(recipients)} clients: {', '.join(rlist)}")
    
    # Send to each client
    success_count = 0
    for r in recipients:
        payload = f"ROOMSLIST::{'||'.join(rlist)}".encode('utf-8')
        if send_encrypted_to(r, payload):
            success_count += 1
    
    log(f"Room list sent to {success_count}/{len(recipients)} clients")

def broadcast_online_offline_for_room(room):
    with LOCK:
        members = sorted(rooms.get(room, set()))
        registered = sorted(user_db.keys())
        offline = [u for u in registered if u not in members]
    payload = f"ONLINE::{room}::" + "::".join(members)
    for m in members:
        send_encrypted_to(m, payload.encode('utf-8'))
    off_payload = f"OFFLINE::{room}::" + "::".join(offline)
    for m in members:
        send_encrypted_to(m, off_payload.encode('utf-8'))

def broadcast_typing(room, nick, is_typing):
    payload = f"TYPING::{room}::{nick}::{1 if is_typing else 0}".encode('utf-8')
    broadcast_room(room, nick, payload)

def broadcast_file(room, sender, filename, file_bytes):
    stamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
    filename_safe = os.path.basename(filename)
    path = os.path.join(DOWNLOADS_DIR, f"{stamp}_{filename_safe}")
    try:
        with open(path, "wb") as wf:
            wf.write(file_bytes)
        log(f"Saved file from {sender}: {path} ({len(file_bytes)} bytes)")
    except Exception as e:
        log(f"Failed to save file {filename_safe}: {e}")
    
    # Send file to all room members except sender
    payload = f"FILE::{filename_safe}::{len(file_bytes)}".encode('utf-8') + b"||FILEDATA||" + file_bytes
    broadcast_room(room, sender, payload)

# ----------------- cleanup & monitor -----------------
def cleanup_client(nickname, reason="disconnect"):
    with LOCK:
        sock = clients.pop(nickname, None)
        client_keys.pop(nickname, None)
        last_seen.pop(nickname, None)
        typing_status.pop(nickname, None)
        room = nick_to_room.pop(nickname, None) or "default"
        if nickname in rooms.get(room, set()):
            rooms[room].discard(nickname)
            if room != "default" and len(rooms[room]) == 0:
                rooms.pop(room, None)
    log(f"{nickname} removed ({reason})")
    try:
        broadcast_online_offline_for_room(room)
        broadcast_rooms_list()
        broadcast_room(room, nickname, f"SERVER::{nickname} left ({reason})".encode('utf-8'))
    except Exception:
        pass
    try:
        if sock:
            sock.close()
    except Exception:
        pass

def monitor_thread():
    while True:
        now = time.time()
        to_remove = []
        with LOCK:
            for nick, ts in list(last_seen.items()):
                if now - ts > HEARTBEAT_TIMEOUT:
                    to_remove.append(nick)
        for nick in to_remove:
            log(f"[monitor] timeout for {nick}")
            cleanup_client(nick, reason="heartbeat timeout")
        time.sleep(MONITOR_INTERVAL)

# ----------------- client handler -----------------
def handle_client(conn, addr):
    nickname = None
    try:
        # registration/login loop
        while True:
            raw = conn.recv(4096)
            if not raw:
                return
            data = raw.decode(errors="ignore")
            if data.startswith("REGISTER::"):
                _, uname, pwd = data.split("::", 2)
                with LOCK:
                    if uname in user_db:
                        conn.sendall("ERROR::UserExists".encode('utf-8'))
                    else:
                        hashed_pwd = hash_password(pwd)
                        user_db[uname] = hashed_pwd
                        save_users()
                        log(f"New user registered: {uname}")
                        conn.sendall("OK::Registration successful".encode('utf-8'))
            elif data.startswith("LOGIN::"):
                _, uname, pwd = data.split("::", 2)
                with LOCK:
                    if uname not in user_db or not check_password(pwd, user_db[uname]):
                        conn.sendall("ERROR::InvalidCredentials".encode('utf-8'))
                    else:
                        conn.sendall(f"OK::Login successful::{uname}".encode('utf-8'))
                        nickname = uname
                        break
            else:
                conn.sendall("ERROR::UnknownCommand".encode('utf-8'))

        # send PUBKEY header (64 bytes) then PEM
        header = f"PUBKEY::{len(server_public_pem)}".encode()
        conn.sendall(header.ljust(64, b" "))
        conn.sendall(server_public_pem)

        # receive SYMKEYLEN header (128) then encrypted symmetric key
        hdr = recv_exact(conn, 128).decode().strip()
        if not hdr.startswith("SYMKEYLEN::"):
            conn.close()
            return
        enc_len = int(hdr.split("::", 1)[1])
        enc_key = recv_exact(conn, enc_len)
        symmetric = server_rsa_private.decrypt(
            enc_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        fernet = Fernet(symmetric)

        # register client server side
        with LOCK:
            clients[nickname] = conn
            client_keys[nickname] = fernet
            nick_to_room[nickname] = "default"
            rooms.setdefault("default", set()).add(nickname)
            typing_status[nickname] = False
            last_seen[nickname] = time.time()

        log(f"{nickname} connected from {addr}")
        
        # Send current rooms list
        time.sleep(0.2)
        with LOCK:
            rlist = sorted(rooms.keys())
        send_encrypted_to(nickname, f"ROOMSLIST::{'||'.join(rlist)}".encode('utf-8'))
        
        # Broadcast online/offline status
        broadcast_online_offline_for_room("default")
        broadcast_room("default", nickname, f"SERVER::{nickname} joined default".encode('utf-8'))

        while True:
            header_raw = recv_exact(conn, 256)
            header = header_raw.decode(errors="ignore").strip()
            if not header.startswith("ENCRYPTED::"):
                continue
            enc_len = int(header.split("::", 1)[1])
            token = recv_exact(conn, enc_len)
            try:
                plain = fernet.decrypt(token)
            except Exception:
                continue

            with LOCK:
                last_seen[nickname] = time.time()

            # file payload
            if b"||FILEDATA||" in plain:
                meta, fileb = plain.split(b"||FILEDATA||", 1)
                parts = meta.decode(errors="ignore").split("::")
                if parts[0] == "FILE":
                    fname = parts[1]
                    room = nick_to_room.get(nickname, "default")
                    log(f"[{room}] {nickname} sent file: {fname} ({len(fileb)} bytes)")
                    broadcast_file(room, nickname, fname, fileb)
                continue

            text = plain.decode(errors="ignore")

            # typing indicator
            if text.startswith("/typing::"):
                state = text.split("::", 1)[1].strip()
                is_typing = state == "1"
                with LOCK:
                    typing_status[nickname] = is_typing
                room = nick_to_room.get(nickname, "default")
                broadcast_typing(room, nickname, is_typing)
                continue

            # heartbeat
            if text.startswith("/ping"):
                continue

            # list rooms
            if text.startswith("/rooms"):
                with LOCK:
                    rlist = sorted(rooms.keys())
                rooms_payload = f"ROOMSLIST::{'||'.join(rlist)}".encode('utf-8')
                log(f"{nickname} requested room list: {', '.join(rlist)}")
                success = send_encrypted_to(nickname, rooms_payload)
                if success:
                    log(f"Sent room list to {nickname}: {', '.join(rlist)}")
                else:
                    log(f"Failed to send room list to {nickname}")
                continue

            # create room
            if text.startswith("/create "):
                new_room = text.split(" ", 1)[1].strip()
                if not new_room:
                    send_encrypted_to(nickname, "SERVER::Error: Room name cannot be empty".encode('utf-8'))
                    continue
                
                created = False
                with LOCK:
                    if new_room in rooms:
                        send_encrypted_to(nickname, f"SERVER::Error: Room '{new_room}' already exists".encode('utf-8'))
                        log(f"{nickname} tried to create existing room: {new_room}")
                    else:
                        rooms[new_room] = set()
                        created = True
                        log(f"{nickname} created room: {new_room}")
                
                if created:
                    # Send confirmation to creator
                    success = send_encrypted_to(nickname, f"SERVER::✓ Room '{new_room}' created successfully!".encode('utf-8'))
                    if success:
                        log(f"Sent creation confirmation to {nickname}")
                    else:
                        log(f"Failed to send confirmation to {nickname}")
                    
                    time.sleep(0.15)  # Small delay for message delivery
                    
                    # Broadcast updated room list to ALL clients
                    broadcast_rooms_list()
                continue

            # join room
            if text.startswith("/join "):
                join_room = text.split(" ", 1)[1].strip()
                
                old_room = None
                room_exists = False
                already_in_room = False
                
                with LOCK:
                    old_room = nick_to_room.get(nickname, "default")
                    room_exists = join_room in rooms
                    already_in_room = (old_room == join_room)
                
                # Check if room exists (outside LOCK)
                if not room_exists:
                    error_msg = f"SERVER::Error: Room '{join_room}' does not exist. To create room type /create {join_room}"
                    log(f"{nickname} tried to join non-existent room: {join_room}")
                    send_encrypted_to(nickname, error_msg.encode('utf-8'))
                    continue
                
                # Check if already in that room
                if already_in_room:
                    msg = f"SERVER::You are already in room '{join_room}'"
                    log(f"{nickname} already in room: {join_room}")
                    send_encrypted_to(nickname, msg.encode('utf-8'))
                    continue
                
                # Now perform the actual room change
                with LOCK:
                    # Remove from old room
                    if nickname in rooms.get(old_room, set()):
                        rooms[old_room].discard(nickname)
                        if old_room != "default" and len(rooms[old_room]) == 0:
                            rooms.pop(old_room, None)
                            log(f"Room '{old_room}' deleted (empty)")
                    
                    # Add to new room
                    rooms[join_room].add(nickname)
                    nick_to_room[nickname] = join_room
                
                log(f"{nickname} moved from '{old_room}' to '{join_room}'")
                
                # Notify old room members
                broadcast_room(old_room, nickname, f"SERVER::{nickname} left {old_room}".encode('utf-8'))
                
                # Notify new room members
                broadcast_room(join_room, nickname, f"SERVER::{nickname} joined {join_room}".encode('utf-8'))
                
                # Update online/offline lists for both rooms
                broadcast_online_offline_for_room(old_room)
                broadcast_online_offline_for_room(join_room)
                
                # Update rooms list
                broadcast_rooms_list()
                
                # Confirm to user
                confirm_msg = f"SERVER::✓ You joined '{join_room}'"
                success = send_encrypted_to(nickname, confirm_msg.encode('utf-8'))
                if success:
                    log(f"Sent join confirmation to {nickname}")
                else:
                    log(f"Failed to send join confirmation to {nickname}")
                continue

            # leave room
            if text.startswith("/leave"):
                with LOCK:
                    old_room = nick_to_room.get(nickname, "default")
                    if old_room == "default":
                        send_encrypted_to(nickname,
                            "SERVER::You're already in default room. To quit chat, type /quit".encode('utf-8'))
                        continue
                    if nickname in rooms.get(old_room, set()):
                        rooms[old_room].discard(nickname)
                        if len(rooms[old_room]) == 0:
                            rooms.pop(old_room, None)
                    rooms["default"].add(nickname)
                    nick_to_room[nickname] = "default"
                log(f"{nickname} left '{old_room}', moved to default")
                broadcast_room(old_room, nickname, f"SERVER::{nickname} left {old_room}".encode('utf-8'))
                broadcast_room("default", nickname, f"SERVER::{nickname} joined default".encode('utf-8'))
                broadcast_online_offline_for_room(old_room)
                broadcast_online_offline_for_room("default")
                broadcast_rooms_list()
                send_encrypted_to(nickname, "SERVER::✓ You moved to default room.".encode('utf-8'))
                continue

            # quit
            if text.startswith("/quit"):
                room = nick_to_room.get(nickname, "default")
                send_encrypted_to(nickname, "SERVER::Signing you off... Have a great day! GOODBYE!".encode('utf-8'))
                log(f"{nickname} quit from room '{room}'")
                broadcast_room(room, nickname, f"SERVER::{nickname} left the chat.".encode('utf-8'))
                cleanup_client(nickname, reason="quit")
                return

            # normal chat
            room = nick_to_room.get(nickname, "default")
            log(f"[{room}] {nickname}: {text}")
            broadcast_room(room, nickname, f"{nickname}::MSG::{text}".encode('utf-8'))

    except ConnectionError:
        if nickname:
            cleanup_client(nickname, "disconnected")
    except Exception as ex:
        log(f"Server exception for {nickname}: {ex}")
        if nickname:
            cleanup_client(nickname, "error")
    finally:
        try:
            conn.close()
        except Exception:
            pass

# ----------------- server main -----------------
def start_server():
    load_users()
    log("Server starting...")
    threading.Thread(target=monitor_thread, daemon=True).start()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen()
    log(f"Server listening on {HOST}:{PORT}")
    print(f"[SERVER] Listening on {HOST}:{PORT}")
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    start_server()