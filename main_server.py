#!/usr/bin/env python3
from wa_server import Server

SERVER_PORT: int = 7778

if __name__ == "__main__":
    server: Server = Server(SERVER_PORT)
    server.start()
