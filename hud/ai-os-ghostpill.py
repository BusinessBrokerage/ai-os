#!/usr/bin/env python3
"""AI-OS GhostPill HUD Listener - v2.5 Production Edition"""

import argparse
import json
import os
import socket
import sys


def get_socket_path():
    """Get the AI-OS daemon socket path."""
    return "/run/ai-os/ai-osd.sock"


def connect_to_daemon():
    """Connect to the AI-OS daemon via Unix socket."""
    if not hasattr(socket, "AF_UNIX"):
        return None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        sock.connect(get_socket_path())
        return sock
    except (socket.error, OSError):
        return None


def send_request(sock, event_type):
    """Send a request to the daemon and receive response."""
    if not sock:
        return None
    
    try:
        payload = json.dumps({"event": event_type}).encode('utf-8')
        sock.sendall(payload)
        
        response = b''
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
        
        return json.loads(response.decode('utf-8'))
    except (json.JSONDecodeError, socket.error):
        return None


def generate_ghost_pill(event_type):
    """Generate a GhostPill JSON object for the HUD."""
    
    if event_type == "RequireHumanApproval":
        pill = {
            "text": "⚠️ Human Approval Required",
            "tooltip": f"Action requires human intervention. Event: {event_type}",
            "class": "warning",
            "event": event_type
        }
    elif event_type == "GhostPillVerified":
        pill = {
            "text": "✅ Verified",
            "tooltip": f"AI-OS verification complete. Event: {event_type}",
            "class": "success",
            "event": event_type
        }
    elif event_type == "GamingVramYielded":
        pill = {
            "text": "🎮 VRAM Yielded",
            "tooltip": f"GPU memory freed for gaming. Event: {event_type}",
            "class": "info",
            "event": event_type
        }
    else:
        pill = {
            "text": f"{event_type} Event",
            "tooltip": f"AI-OS event processed. Type: {event_type}",
            "class": "neutral",
            "event": event_type
        }
    
    return pill


def demo_mode():
    """Run in demo mode, output one JSON object."""
    # Generate a sample GhostPill event
    event = generate_ghost_pill("RequireHumanApproval")
    print(json.dumps(event))
    sys.exit(0)


def main():
    parser = argparse.ArgumentParser(description="AI-OS GhostPill HUD Listener v2.5")
    parser.add_argument("--demo", action="store_true", help="Run in demo mode with sample output")
    
    args = parser.parse_args()
    
    if args.demo:
        demo_mode()
    else:
        # Connect to daemon and stream newline-delimited JSON events
        sock = connect_to_daemon()
        
        if sock is None:
            print("Error: Could not connect to AI-OS daemon", file=sys.stderr)
            sys.exit(1)
        
        try:
            sock.settimeout(None)
            with sock.makefile("r", encoding="utf-8") as stream:
                for line in stream:
                    raw = line.strip()
                    if not raw:
                        continue
                    try:
                        payload = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    event_type = str(payload.get("event") or payload.get("type") or "Unknown")
                    print(json.dumps(generate_ghost_pill(event_type)), flush=True)
        except KeyboardInterrupt:
            pass
        finally:
            sock.close()


if __name__ == "__main__":
    main()
