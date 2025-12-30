
import socket
import threading
import os
import time
import io
import datetime
import signal
import sys

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.fernet import Fernet

# optional colors
try:
    from colorama import init as color_init, Fore, Style
    color_init()
    USE_COLOR = True
except Exception:
    USE_COLOR = False
    class Dummy:
        def __getattr__(self, name): return ""
    Fore = Style = Dummy()

# optional voice libs
try:
    import sounddevice as sd
    from scipy.io.wavfile import write as wav_write
    AUDIO_OK = True
except Exception:
    AUDIO_OK = False

SERVER = "10.19.109.176"
PORT = 55555
DOWNLOADS = "downloads"
os.makedirs(DOWNLOADS, exist_ok=True)

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect((SERVER, PORT))

nickname = None
fernet = None
current_room = "default"
typing_flag = False
running = True
available_rooms = ["default"]

def recv_exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise ConnectionError("socket closed")
        data += chunk
    return data

def listener(fernet_obj):
    global current_room, running, available_rooms
    while running:
        try:
            header = recv_exact(sock, 256).decode().strip()
            if not header.startswith("ENCRYPTED::"):
                continue
            enc_len = int(header.split("::", 1)[1])
            token = recv_exact(sock, enc_len)
            try:
                plain = fernet_obj.decrypt(token)
            except Exception:
                continue

            # Debug: uncomment to see raw messages
            # print(f"\n[DEBUG] Received: {plain[:100]}")

            # Handle new ROOMSLIST format
            if plain.startswith(b"ROOMSLIST::"):
                rooms_str = plain.decode().split("::", 1)[1]
                if rooms_str:
                    available_rooms = rooms_str.split("||")
                    print(f"\n{Fore.CYAN}═══ Available Rooms ═══{Style.RESET_ALL}")
                    for idx, room in enumerate(available_rooms, 1):
                        marker = "👉" if room == current_room else "  "
                        print(f"{marker} {idx}. {Fore.YELLOW}{room}{Style.RESET_ALL}")
                    print(f"{Fore.CYAN}═══════════════════════{Style.RESET_ALL}")
                else:
                    available_rooms = ["default"]
                    print(f"\n{Fore.CYAN}Available Rooms:{Style.RESET_ALL} default")
                print("> ", end="", flush=True)
                continue

            # Legacy ROOMS format (backward compatibility)
            if plain.startswith(b"ROOMS::"):
                rooms = plain.decode().split("::", 1)[1]
                if rooms:
                    available_rooms = rooms.split("::")
                    print(f"\n{Fore.CYAN}Available Rooms:{Style.RESET_ALL} {rooms}")
                else:
                    print(f"\n{Fore.CYAN}Available Rooms:{Style.RESET_ALL} default")
                print("> ", end="", flush=True)
                continue

            if plain.startswith(b"ONLINE::"):
                parts = plain.decode().split("::")
                if len(parts) >= 3:
                    room = parts[1]
                    users = parts[2:] if parts[2:] else []
                    if users:
                        print(f"\n{Fore.GREEN}Online in {room}:{Style.RESET_ALL} {', '.join(users)}")
                    else:
                        print(f"\n{Fore.GREEN}Online in {room}:{Style.RESET_ALL} (none)")
                    print("> ", end="", flush=True)
                continue

            if plain.startswith(b"OFFLINE::"):
                parts = plain.decode().split("::")
                if len(parts) >= 3:
                    room = parts[1]
                    users = parts[2:] if parts[2:] else []
                    if users:
                        print(f"\n{Fore.MAGENTA}Offline:{Style.RESET_ALL} {', '.join(users)}")
                    print("> ", end="", flush=True)
                continue

            if plain.startswith(b"TYPING::"):
                parts = plain.decode().split("::")
                if len(parts) >= 4:
                    _, room, user, state = parts[0], parts[1], parts[2], parts[3]
                    if user != nickname and state == "1" and room == current_room:
                        print(f"\r{Fore.YELLOW}✏️  {user} is typing...{Style.RESET_ALL}\n> ", end="", flush=True)
                continue

            if b"||FILEDATA||" in plain:
                meta, fb = plain.split(b"||FILEDATA||", 1)
                parts = meta.decode(errors="ignore").split("::")
                if len(parts) >= 2:
                    fname = parts[1]
                    save_path = os.path.join(DOWNLOADS, fname)
                    with open(save_path, "wb") as wf:
                        wf.write(fb)
                    print(f"\n{Fore.MAGENTA}📎 Received file '{fname}' ({len(fb)} bytes) → saved to {save_path}{Style.RESET_ALL}")
                    print("> ", end="", flush=True)
                continue

            txt = plain.decode(errors="ignore")
            if "::MSG::" in txt:
                who, _, msg = txt.partition("::MSG::")
                print(f"\n{Fore.CYAN}{who}:{Style.RESET_ALL} {msg}")
                print("> ", end="", flush=True)
            elif txt.startswith("SERVER::"):
                server_msg = txt[8:]
                
                # Update current_room based on server messages
                if "You joined '" in server_msg and server_msg.startswith("✓"):
                    # Extract room name from confirmation message
                    room_name = server_msg.split("'")[1] if "'" in server_msg else None
                    if room_name:
                        current_room = room_name
                        print(f"\n{Fore.GREEN}[Server]{Style.RESET_ALL} {server_msg} {Fore.MAGENTA}(Current room: {current_room}){Style.RESET_ALL}")
                    else:
                        print(f"\n{Fore.GREEN}[Server]{Style.RESET_ALL} {server_msg}")
                elif "You moved to default room" in server_msg:
                    current_room = "default"
                    print(f"\n{Fore.GREEN}[Server]{Style.RESET_ALL} {server_msg} {Fore.MAGENTA}(Current room: {current_room}){Style.RESET_ALL}")
                else:
                    print(f"\n{Fore.GREEN}[Server]{Style.RESET_ALL} {server_msg}")
                
                print("> ", end="", flush=True)
            else:
                print(f"\n{Fore.GREEN}{txt}{Style.RESET_ALL}")
                print("> ", end="", flush=True)

        except Exception as e:
            if running:
                print(f"\nListener error: {e}")
            break

def send_encrypted(payload_bytes):
    global fernet
    if not fernet:
        raise RuntimeError("Encryption key not established")
    token = fernet.encrypt(payload_bytes)
    header = f"ENCRYPTED::{len(token)}".ljust(256, " ").encode()
    sock.sendall(header)
    sock.sendall(token)

def ping_loop():
    global running
    while running:
        try:
            if fernet:
                send_encrypted(b"/ping")
            time.sleep(8)
        except Exception:
            break

def graceful(signum, frame):
    global running
    running = False
    try:
        if fernet:
            send_encrypted(b"/quit")
    except:
        pass
    try:
        sock.close()
    except:
        pass
    print("\nSigning you off… Have a great day! GOODBYE!")
    sys.exit(0)

def send_typing(flag):
    try:
        send_encrypted(f"/typing::{1 if flag else 0}".encode())
    except:
        pass

def recv_auth_response_and_leftover():
    buf = sock.recv(8192)
    if not buf:
        raise ConnectionError("socket closed during auth")
    idx = buf.find(b"PUBKEY::")
    if idx >= 0:
        resp_bytes = buf[:idx]
        leftover = buf[idx:]
    else:
        resp_bytes = buf
        leftover = b""
    try:
        resp_text = resp_bytes.decode(errors="ignore").strip()
    except Exception:
        resp_text = ""
    return resp_text, leftover

def main():
    global nickname, fernet, current_room, typing_flag, running
    signal.signal(signal.SIGINT, graceful)

    print(f"{Fore.CYAN}=== Secure Chat Client ==={Style.RESET_ALL}")
    
    while True:
        print("\n1: Register new account")
        print("2: Login to existing account")
        ch = input("Enter your choice (1 or 2): ").strip()
        
        if ch not in ("1", "2"):
            print(f"{Fore.RED}Invalid choice! Please enter 1 or 2.{Style.RESET_ALL}")
            continue

        user = input("Username: ").strip()
        if not user:
            print(f"{Fore.RED}Username cannot be empty!{Style.RESET_ALL}")
            continue
            
        pwd = input("Password: ").strip()
        if not pwd:
            print(f"{Fore.RED}Password cannot be empty!{Style.RESET_ALL}")
            continue

        if ch == "1":
            sock.sendall(f"REGISTER::{user}::{pwd}".encode())
        else:
            sock.sendall(f"LOGIN::{user}::{pwd}".encode())

        resp_text, leftover = recv_auth_response_and_leftover()
        if not resp_text:
            print(f"{Fore.RED}Empty response from server.{Style.RESET_ALL}")
            continue

        if not resp_text.startswith("OK::"):
            if resp_text.startswith("ERROR::"):
                error_msg = resp_text.split("::", 1)[1] if "::" in resp_text else resp_text
                print(f"{Fore.RED}Server: {error_msg}{Style.RESET_ALL}")
            else:
                print(f"{Fore.RED}Server: {resp_text}{Style.RESET_ALL}")
            continue

        parts = resp_text.split("::", 2)
        if len(parts) >= 2:
            print(f"{Fore.GREEN}{parts[1]}{Style.RESET_ALL}")
        else:
            print(f"{Fore.GREEN}{resp_text}{Style.RESET_ALL}")

        if ch == "2":
            nickname = user
            buf = leftover
            if not buf.startswith(b"PUBKEY::"):
                tmp = sock.recv(4096)
                buf += tmp
            idx = buf.find(b"PUBKEY::")
            if idx < 0:
                header_bytes = recv_exact(sock, 64)
                header_str = header_bytes.decode(errors="ignore").strip()
                pem_len = int(header_str.split("::", 1)[1])
                server_pem = recv_exact(sock, pem_len)
            else:
                if idx > 0:
                    buf = buf[idx:]
                while len(buf) < 64:
                    buf += sock.recv(4096)
                header_bytes = buf[:64]
                rest = buf[64:]
                header_str = header_bytes.decode(errors="ignore").strip()
                pem_len = int(header_str.split("::", 1)[1])
                if len(rest) >= pem_len:
                    server_pem = rest[:pem_len]
                else:
                    server_pem = rest + recv_exact(sock, pem_len - len(rest))

            from cryptography.hazmat.primitives import serialization
            server_pub = serialization.load_pem_public_key(server_pem)

            my_key = Fernet.generate_key()
            enc_key = server_pub.encrypt(
                my_key,
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            sock.sendall(f"SYMKEYLEN::{len(enc_key)}".encode().ljust(128, b" "))
            sock.sendall(enc_key)
            fernet = Fernet(my_key)
            break
        else:
            print(f"\n{Fore.YELLOW}Registration successful! Please login now.{Style.RESET_ALL}\n")
            continue

    threading.Thread(target=listener, args=(fernet,), daemon=True).start()
    threading.Thread(target=ping_loop, daemon=True).start()

    time.sleep(0.5)  # Give listener time to receive initial messages
    
    print(f"\n{Fore.CYAN}╔════════════════════════════════════════╗{Style.RESET_ALL}")
    print(f"{Fore.CYAN}║         Welcome to Secure Chat!        ║{Style.RESET_ALL}")
    print(f"{Fore.CYAN}╚════════════════════════════════════════╝{Style.RESET_ALL}")
    print(f"\n{Fore.YELLOW}Available Commands:{Style.RESET_ALL}")
    print(f"  {Fore.CYAN}/rooms{Style.RESET_ALL}           - List all available rooms")
    print(f"  {Fore.CYAN}/create <name>{Style.RESET_ALL}   - Create a new room")
    print(f"  {Fore.CYAN}/join <name>{Style.RESET_ALL}     - Join an existing room")
    print(f"  {Fore.CYAN}/leave{Style.RESET_ALL}           - Leave current room (back to default)")
    print(f"  {Fore.CYAN}/send <path>{Style.RESET_ALL}     - Send a file")
    print(f"  {Fore.CYAN}/voice{Style.RESET_ALL}           - Record and send 5s voice message")
    print(f"  {Fore.CYAN}/quit{Style.RESET_ALL}            - Exit the chat\n")
    print(f"{Fore.MAGENTA}Currently in room: {current_room}{Style.RESET_ALL}\n")

    while running:
        try:
            line = input("> ").strip()
            if not line:
                continue

            # typing start
            typing_flag = True
            send_typing(True)
            time.sleep(0.05)

            if line.startswith("/send "):
                path = line[len("/send "):].strip()
                if not os.path.exists(path):
                    print(f"{Fore.RED}File not found: {path}{Style.RESET_ALL}")
                    send_typing(False)
                    continue
                try:
                    with open(path, "rb") as rf:
                        fb = rf.read()
                    fname = os.path.basename(path)
                    payload = f"FILE::{fname}::{len(fb)}".encode() + b"||FILEDATA||" + fb
                    send_encrypted(payload)
                    print(f"{Fore.GREEN}✓ File '{fname}' sent ({len(fb)} bytes){Style.RESET_ALL}")
                except Exception as e:
                    print(f"{Fore.RED}Failed to send file: {e}{Style.RESET_ALL}")
                send_typing(False)
                continue

            if line == "/rooms":
                send_encrypted(b"/rooms")
                send_typing(False)
                # Response will be shown by listener automatically
                continue

            if line.startswith("/create "):
                room_name = line[len("/create "):].strip()
                if not room_name:
                    print(f"{Fore.RED}Please specify a room name: /create <room_name>{Style.RESET_ALL}")
                else:
                    send_encrypted(line.encode())
                    # Don't wait - let listener show the response naturally
                send_typing(False)
                continue

            if line.startswith("/join "):
                room_name = line[len("/join "):].strip()
                if not room_name:
                    print(f"{Fore.RED}Please specify a room name: /join <room_name>{Style.RESET_ALL}")
                else:
                    send_encrypted(line.encode())
                    # Don't update current_room here - wait for server confirmation
                    # Server will confirm and listener will update it
                send_typing(False)
                continue

            if line.startswith("/voice"):
                if not AUDIO_OK:
                    print(f"{Fore.RED}Audio libraries not installed. Install: pip install sounddevice scipy{Style.RESET_ALL}")
                    send_typing(False)
                    continue
                dur = 5
                fs = 44100
                print(f"{Fore.YELLOW}🎤 Recording for {dur} seconds...{Style.RESET_ALL}")
                try:
                    rec = sd.rec(int(dur * fs), samplerate=fs, channels=1)
                    sd.wait()
                    buf = io.BytesIO()
                    wav_write(buf, fs, rec)
                    b = buf.getvalue()
                    fname = f"voice_{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}.wav"
                    payload = f"FILE::{fname}::{len(b)}".encode() + b"||FILEDATA||" + b
                    send_encrypted(payload)
                    print(f"{Fore.GREEN}✓ Voice message sent ({len(b)} bytes){Style.RESET_ALL}")
                except Exception as e:
                    print(f"{Fore.RED}Failed to record/send voice: {e}{Style.RESET_ALL}")
                send_typing(False)
                continue

            if line == "/leave":
                if current_room == "default":
                    print(f"{Fore.YELLOW}You're already in the default room. Use /quit to exit the chat.{Style.RESET_ALL}")
                    send_typing(False)
                    continue
                send_encrypted(b"/leave")
                current_room = "default"
                # Server will confirm, listener will show it
                send_typing(False)
                continue

            if line == "/quit":
                send_encrypted(b"/quit")
                running = False
                print("\nSigning you off… Have a great day! GOODBYE!")
                time.sleep(0.5)
                sock.close()
                break

            # normal message
            send_encrypted(line.encode())
            send_typing(False)

        except KeyboardInterrupt:
            graceful(None, None)
            break
        except Exception as e:
            print(f"{Fore.RED}Send error: {e}{Style.RESET_ALL}")
            try:
                sock.close()
            except:
                pass
            break

if __name__ == "__main__":
    main()