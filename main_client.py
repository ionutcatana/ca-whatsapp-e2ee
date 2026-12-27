#!/usr/bin/env python3
from wa_client import Client

SERVER_IP: str = "127.0.0.1"
SERVER_PORT: int = 7778

if __name__ == "__main__":
    client: Client = Client(SERVER_IP, SERVER_PORT)
    while True:
        command: list[str] = input("MSG <user_id> <message>\n").split(" ")
        if command[0] == "MSG":
            user_id: int = int(command[1])
            message: str = " ".join(command[2:])
            client.send_message(user_id, message)
        elif command[0] == "RECV":
            received_message: str | None = client.recv_message()
            print(received_message)
