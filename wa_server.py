import socket
import struct
import threading

from cryptography.hazmat.primitives.asymmetric import x25519

TCP_IP: str = "127.0.0.1"
MAX_CLIENTS: int = 10


class ClientRecord:
    """Structure for keeping record of a client's public keys"""

    def __init__(
        self,
        identity_key: x25519.X25519PublicKey,
        signed_prekey: x25519.X25519PublicKey,
        one_time_prekeys: list[x25519.X25519PublicKey],
        client_socket: socket.socket,
    ) -> None:
        self.identity_key: x25519.X25519PublicKey = identity_key
        self.signed_prekey: x25519.X25519PublicKey = signed_prekey
        self.one_time_prekeys: list[x25519.X25519PublicKey] = one_time_prekeys
        self.client_socket: socket.socket = client_socket


class Server:
    def __init__(self, port: int) -> None:
        self.port: int = port
        self.next_id: int = 1
        self.registered_clients: dict[int, ClientRecord] = {}

    def start(self) -> None:
        """Start listening to client connections"""
        print(f"Starting server on port {self.port}")
        server_socket: socket.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((TCP_IP, self.port))
        server_socket.listen(MAX_CLIENTS)
        while True:
            client_socket, client_address = (
                server_socket.accept()
            )  # connection with new client
            print("New client from address " + str(client_address))
            threading.Thread(
                target=self.on_new_client, args=(client_socket, client_address)
            ).start()

        server_socket.close()

    def on_new_client(
        self, client_socket: socket.socket, client_address: tuple[str, int]
    ) -> None:
        """Runs when a new client connects to the server"""
        identity_key: x25519.X25519PublicKey = (
            x25519.X25519PublicKey.from_public_bytes(client_socket.recv(32))
        )
        print("Received identity key = " + identity_key.public_bytes_raw().hex())
        signed_prekey: x25519.X25519PublicKey = (
            x25519.X25519PublicKey.from_public_bytes(client_socket.recv(32))
        )
        print("Received signed prekey = " + signed_prekey.public_bytes_raw().hex())
        one_time_prekey_count: int = struct.unpack("!i", client_socket.recv(4))[0]
        one_time_prekeys: list[x25519.X25519PublicKey] = []
        for index in range(one_time_prekey_count):
            one_time_prekeys.append(
                x25519.X25519PublicKey.from_public_bytes(client_socket.recv(32))
            )
            print(
                "Received one-time prekey = "
                + one_time_prekeys[index].public_bytes_raw().hex()
            )

        user_id: int = self.register_client(
            identity_key, signed_prekey, one_time_prekeys, client_socket
        )
        client_socket.send(struct.pack("!i", user_id))

        while True:
            command: bytes = client_socket.recv(4)
            if not command:
                break

            if command == b"GENS":  # GENerate Session
                raw_id: bytes = client_socket.recv(4)
                recipient_user_id: int = struct.unpack("!i", raw_id)[0]
                if recipient_user_id not in self.registered_clients:
                    client_socket.send(b"FAIL")
                    continue
                client_socket.send(b"GOOD")
                # Send Irec, Srec, Orec to initiator
                recipient_identity_key: x25519.X25519PublicKey = (
                    self.registered_clients[recipient_user_id].identity_key
                )
                recipient_signed_prekey: x25519.X25519PublicKey = (
                    self.registered_clients[recipient_user_id].signed_prekey
                )
                recipient_one_time_prekey: x25519.X25519PublicKey = (
                    self.registered_clients[recipient_user_id].one_time_prekeys.pop()
                )
                client_socket.send(recipient_identity_key.public_bytes_raw())
                client_socket.send(recipient_signed_prekey.public_bytes_raw())
                client_socket.send(recipient_one_time_prekey.public_bytes_raw())

                # get Eini from initiator
                initiator_ephemeral_key: x25519.X25519PublicKey = (
                    x25519.X25519PublicKey.from_public_bytes(client_socket.recv(32))
                )

                recipient_socket: socket.socket = self.registered_clients[
                    recipient_user_id
                ].client_socket
                recipient_socket.send(b"NEWS")  # NEW Session
                recipient_socket.send(struct.pack("!i", user_id))
                # Send Eini, Iini, Orec to recipient
                recipient_socket.send(initiator_ephemeral_key.public_bytes_raw())
                recipient_socket.send(identity_key.public_bytes_raw())
                recipient_socket.send(recipient_one_time_prekey.public_bytes_raw())

            if command == b"SEND":  # SEND Message
                # Get recipient user id
                raw_id = client_socket.recv(4)
                recipient_user_id = struct.unpack("!i", raw_id)[0]

                recipient_socket = self.registered_clients[
                    recipient_user_id
                ].client_socket
                recipient_socket.send(b"MESG")  # send message tag

                # Send sender user id
                recipient_socket.send(struct.pack("!i", user_id))

                # Forward sender ephemeral key
                sender_ephemeral_key: bytes = client_socket.recv(32)
                recipient_socket.send(sender_ephemeral_key)

                # Forward message length
                raw_message_length: bytes = client_socket.recv(4)
                if len(raw_message_length) != 4:
                    print("Error: Received incomplete message length")
                    continue

                recipient_socket.send(raw_message_length)

                # Forward message
                message_length: int = struct.unpack("!i", raw_message_length)[0]
                raw_message: bytes = client_socket.recv(message_length)
                recipient_socket.send(raw_message)

    def register_client(
        self,
        identity_key: x25519.X25519PublicKey,
        signed_prekey: x25519.X25519PublicKey,
        one_time_prekeys: list[x25519.X25519PublicKey],
        client_socket: socket.socket,
    ) -> int:
        """Registers new client's identity_key, signed_prekey, and one_time_prekeys and returns the new client's id"""
        new_client: ClientRecord = ClientRecord(
            identity_key, signed_prekey, one_time_prekeys, client_socket
        )

        user_id: int = self.next_id
        self.next_id += 1

        self.registered_clients[user_id] = new_client

        return user_id


if __name__ == "__main__":
    server = Server(port=8080)
    server.start()
