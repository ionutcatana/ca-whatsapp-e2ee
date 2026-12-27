import socket
import struct
import threading

from cryptography.hazmat.primitives.asymmetric import x25519

TCP_IP = "127.0.0.1"
MAX_CLIENTS = 10


class ClientRecord:
    """Structure for keeping record of a client's public keys"""

    def __init__(
        self,
        I: x25519.X25519PublicKey,
        S: x25519.X25519PublicKey,
        O_queue: list[x25519.X25519PublicKey],
        clientsocket: socket.socket,
    ):
        self.I = I
        self.S = S
        self.O_queue = O_queue
        self.s = clientsocket


class Server:
    def __init__(self, port):
        self.port = port
        self.next_id = 1
        self.registered_clients = {}

    def start(self):
        """Start listening to client connections"""
        print("Starting server on port %d" % self.port)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((TCP_IP, self.port))
        s.listen(MAX_CLIENTS)
        while True:
            c, addr = s.accept()  # connection with new client
            print("New client from address " + str(addr))
            threading.Thread(target=self.on_new_client, args=(c, addr)).start()

        s.close()

    def on_new_client(self, clientsocket: socket.socket, addr):
        """Runs when a new client connects to the server"""
        I = x25519.X25519PublicKey.from_public_bytes(clientsocket.recv(32))
        print("Received I = " + I.public_bytes_raw().hex())
        S = x25519.X25519PublicKey.from_public_bytes(clientsocket.recv(32))
        print("Received S = " + S.public_bytes_raw().hex())
        o_num: int = struct.unpack("!i", clientsocket.recv(4))[0]
        O_queue: list[x25519.X25519PublicKey] = []
        for i in range(o_num):
            O_queue.append(
                x25519.X25519PublicKey.from_public_bytes(clientsocket.recv(32))
            )
            print("Received O = " + O_queue[i].public_bytes_raw().hex())

        user_id = self.register_client(I, S, O_queue, clientsocket)
        clientsocket.send(struct.pack("!i", user_id))

        while True:
            cmd = clientsocket.recv(4)
            if not cmd:
                break

            if cmd == b"GENS":  # GENerate Session
                raw_id = clientsocket.recv(4)
                rec_user_id = struct.unpack("!i", raw_id)[0]
                if rec_user_id not in self.registered_clients:
                    clientsocket.send(b"FAIL")
                    continue
                clientsocket.send(b"GOOD")
                # Send Irec, Srec, Orec to initiator
                Irec = self.registered_clients[rec_user_id].I
                Srec = self.registered_clients[rec_user_id].S
                Orec = self.registered_clients[rec_user_id].O_queue.pop()
                clientsocket.send(Irec.public_bytes_raw())
                clientsocket.send(Srec.public_bytes_raw())
                clientsocket.send(Orec.public_bytes_raw())

                # get Eini from initiator
                Eini = x25519.X25519PublicKey.from_public_bytes(clientsocket.recv(32))

                rec_clientsocket = self.registered_clients[rec_user_id].s
                rec_clientsocket.send(b"NEWS")  # NEW Session
                rec_clientsocket.send(struct.pack("!i", user_id))
                # Send Eini, Iini, Orec to recipient
                rec_clientsocket.send(Eini.public_bytes_raw())
                rec_clientsocket.send(I.public_bytes_raw())
                rec_clientsocket.send(Orec.public_bytes_raw())

            if cmd == b"SEND":  # SEND Message
                # Get recipient user id
                raw_id = clientsocket.recv(4)
                rec_user_id = struct.unpack("!i", raw_id)[0]

                rec_clientsocket = self.registered_clients[rec_user_id].s
                rec_clientsocket.send(b"MESG")  # send message tag

                # Send sender user id
                rec_clientsocket.send(struct.pack("!i", user_id))

                # Forward sender ephemeral key
                eph_s = clientsocket.recv(32)
                rec_clientsocket.send(eph_s)

                # Forward message length
                raw_mlen = clientsocket.recv(4)
                if len(raw_mlen) != 4:
                    print("Error: Received incomplete message length")
                    continue

                rec_clientsocket.send(raw_mlen)

                # Forward message
                mlen = struct.unpack("!i", raw_mlen)[0]
                raw_msg = clientsocket.recv(mlen)
                rec_clientsocket.send(raw_msg)

    def register_client(self, I, S, O_queue, clientsocket):
        """Registers new client's I, S, and O_queue and returns the new client's id"""
        new_client = ClientRecord(I, S, O_queue, clientsocket)

        user_id = self.next_id
        self.next_id += 1

        self.registered_clients[user_id] = new_client

        return user_id


if __name__ == "__main__":
    server = Server(port=8080)
    server.start()
