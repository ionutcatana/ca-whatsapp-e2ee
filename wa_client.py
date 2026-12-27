import hashlib
import hmac
import os
import socket
import struct
from math import ceil

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

NUM_ONE_TIME_PREKEYS = 10  # number of initial One-Time Pre Keys

HASH_LENGTH = 32


def hmac_sha256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf(length, input_key_material, salt=b""):
    """Parameters:

    length: output length in bytes
    input_key_material: input key material
    """
    pseudo_random_key = hmac_sha256(salt, input_key_material)
    block = b""
    output_key_material = b""
    for index in range(ceil(1.0 * length / HASH_LENGTH)):
        block = hmac_sha256(pseudo_random_key, block + bytes([1 + index]))
        output_key_material += block
    return output_key_material[:length]


class ClientSession:
    def __init__(
        self, root_key, chain_key_send, chain_key_recv, ephemeral_own, ephemeral_peer
    ):
        self.root_key = root_key
        self.chain_key_send = chain_key_send
        self.chain_key_recv = chain_key_recv
        self.ephemeral_own = ephemeral_own
        self.ephemeral_peer = ephemeral_peer

    def update_keys(self, ephemeral_peer):
        """Performs vertical ratcheting

        Updates root & chain keys to match peer's (for decrypting its messages)
        Then updates root & chain keys again with fresh ephemeral key (for
        encrypting my messages)
        """
        self.ephemeral_peer = ephemeral_peer
        # Update RootKey & receiving ChainKey
        # TODO 2 Obtain new root_key and chain_key_recv from hkdf over
        # DH(ephemeral_own, ephemeral_peer) and root_key (can be used as salt parameter in hkdf)
        # Hint: dh_secret = self.ephemeral_own.exchange(self.ephemeral_peer)
        self.root_key = b""
        self.chain_key_recv = b""

        # Update RootKey & sending ChainKey
        self.ephemeral_own = (
            x25519.X25519PrivateKey.generate()
        )  # TODO 2 Generate new ephemeral key pair

        # TODO 2 Obtain new root_key and chain_key_send from hkdf over
        # DH(ephemeral_own, ephemeral_peer) and root_key (can be used as salt parameter in hkdf)
        # Hint: dh_secret = self.ephemeral_own.exchange(self.ephemeral_peer)
        self.root_key = b""
        self.chain_key_send = b""


class Client:
    def __init__(self, server_ip, server_port):
        self.identity_key = x25519.X25519PrivateKey.generate()  # Identity Key Pair
        self.signed_prekey = x25519.X25519PrivateKey.generate()  # Signed Pre Key
        self.one_time_prekeys = [
            x25519.X25519PrivateKey.generate() for _ in range(NUM_ONE_TIME_PREKEYS)
        ]  # One-Time Pre Keys

        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.connect((server_ip, server_port))
        self.user_id = self.register()

        # self.existing_sessions[user_id] = session with that user (ClientSession)
        self.existing_sessions = {}  # initially no existing session

    def register(self):
        """Lets the server know about its presence"""
        # TODO 1.1 send public keys of identity_key, signed_prekey and the list of one_time_prekeys to the server
        identity_key_bytes = self.identity_key.public_key().public_bytes_raw()
        self.server_socket.send(identity_key_bytes)
        print("Sent identity key = " + identity_key_bytes.hex())

        signed_prekey_bytes = self.signed_prekey.public_key().public_bytes_raw()
        self.server_socket.send(signed_prekey_bytes)
        print("Sent signed prekey = " + signed_prekey_bytes.hex())

        # You can send the list of one-time prekeys by first sending its length and then the keys one
        # by one; use struct.pack('!i', my_int) to send 4 byte signed integers
        one_time_prekeys_count = len(self.one_time_prekeys)
        self.server_socket.send(struct.pack("!i", one_time_prekeys_count))
        print(f"Sent one-time prekeys count = {one_time_prekeys_count}")

        for one_time_prekey in self.one_time_prekeys:
            one_time_prekey_bytes = one_time_prekey.public_key().public_bytes_raw()
            self.server_socket.send(one_time_prekey_bytes)
            print(f"Sent one-time prekey = {one_time_prekey_bytes.hex()}")
        print("\nFinished sending one-time prekeys\n\n")

        # receive your user id from the server (might need later)
        # use struct.unpack('!i', received_int)[0] to get an integer
        user_id = struct.unpack("!i", self.server_socket.recv(4))[0]
        print(f"Got User ID = {user_id}")
        return user_id

    def get_send_message_key(self, peer_user_id):
        """Gets sending MessageKey using ChainKey from peer_user_id's ClientSession"""
        session = self.existing_sessions[peer_user_id]

        # TODO 2 Generate message_key from chain_key_send (session.chain_key_send)
        # Note: don't forget to convert to bytes!
        # message_key = HMAC_SHA256(ChainKey, 0x01)
        message_key = ...

        # TODO 2 Update chain_key_send
        # ChainKey = HMAC_SHA256(ChainKey, 0x02)
        # Note: once again, don't forget to convert to bytes! 0x02 included!
        session.chain_key_send = None

        return message_key

    def get_recv_message_key(self, peer_user_id):
        """Gets MessageKey using ChainKey from peer_user_id's ClientSession"""
        session = self.existing_sessions[peer_user_id]

        # TODO 2 Generate message_key from chain_key_recv (session.chain_key_recv)
        # message_key = HMAC_SHA256(ChainKey, 0x01)
        message_key = None

        # TODO 2 Update chain_key_recv
        # ChainKey = HMAC_SHA256(ChainKey, 0x02)
        session.chain_key_recv = None

        return message_key

    def pad_message(self, message):
        pad_number = (-len(message)) % 16
        if pad_number == 0:
            pad_number += 16

        message += "".join([chr(pad_number) for _ in range(pad_number)])
        return message

    def unpad_message(self, message):
        pad_number = message[-1]
        message = message[:-pad_number]
        return message

    def send_message(self, to_user_id, message):
        """Sends a message to user with id <to_user_id>

        If there is no existing ClientSession between them, they create one
        """
        if to_user_id not in self.existing_sessions:
            self.setup_session(to_user_id)

        self.server_socket.send(b"SEND")
        self.server_socket.send(struct.pack("!i", to_user_id))

        # Get MessageKey for next message
        message_key = bytes(self.get_send_message_key(to_user_id))

        # Encrypt message using MessageKey
        initialization_vector = os.urandom(16)
        cipher = Cipher(algorithms.AES(message_key), modes.CBC(initialization_vector))
        encryptor = cipher.encryptor()
        message = self.pad_message(message).encode()
        enc_message = encryptor.update(message) + encryptor.finalize()

        # TODO 2 Send own ephemeral public key (get it from the ClientSession with to_user_id)
        # e.g. self.server_socket.send(session.ephemeral_own.public_key().public_bytes_raw())
        session = self.existing_sessions[to_user_id]

    def recv_message(self):
        """Receives a message

        It can be either from a new session exchange (tag=NEWS), or an actual
        message(tag=MESG)
        """
        tag = self.server_socket.recv(4)
        if tag == b"NEWS":  # NEW Session
            initiator_user_id = struct.unpack("!i", self.server_socket.recv(4))[0]
            self.setup_session_rec(initiator_user_id)
            tag = self.server_socket.recv(4)

        if tag == b"MESG":  # message incoming
            # Get sender user id
            sender_user_id = struct.unpack("!i", self.server_socket.recv(4))[0]

            # Get ephemeral key (32 raw bytes)
            raw_ephemeral_peer = self.server_socket.recv(32)

            session = self.existing_sessions[sender_user_id]
            # TODO 3 If received ephemeral_peer is unknown (different than the one stored in the
            # ClientSession), update the keys
            # The first time current ephemeral_peer will be None, so make sure you update in that case also
            if False:  # change with actual condition
                ephemeral_peer = x25519.X25519PublicKey.from_public_bytes(
                    raw_ephemeral_peer
                )
                session.update_keys(ephemeral_peer)

            # Get message length
            message_length = struct.unpack("!i", self.server_socket.recv(4))[0]
            # Get message
            enc_message = self.server_socket.recv(message_length)
            # Decrypt message using MessageKey
            message_key = self.get_recv_message_key(sender_user_id)
            initialization_vector = enc_message[:16]
            enc_message = enc_message[16:]
            cipher = Cipher(
                algorithms.AES(message_key), modes.CBC(initialization_vector)
            )
            decryptor = cipher.decryptor()
            message = decryptor.update(enc_message) + decryptor.finalize()
            message = self.unpad_message(message)

            return message

    def record_new_client_session(self, master_secret, client_id, ephemeral_peer=None):
        """Forges RootKey and ChainKey from master_secret and stores them in a ClientSession

        which is then put in the existing_sessions dictionary
        """

        root_key = master_secret  # master_secret is considered as the base root key
        if ephemeral_peer:  # initiator considers Srec as initial peer ephemeral key
            ephemeral_own = (
                x25519.X25519PrivateKey.generate()
            )  # Generate new send ephemeral key

            # TODO 2 Get root_key and chain_key_send with hkdf over DH(ephemeral_own, ephemeral_peer) and
            # master secret
            # Hint: dh_secret = ephemeral_own.exchange(ephemeral_peer)
            root_key = b""
            chain_key_send = b""  # derived from the updated root_key

            chain_key_recv = (
                None  # Will initialize later, with the first received message
            )

        else:  # the non-initiator (first receiver) will enter this branch
            ephemeral_own = (
                self.signed_prekey
            )  # initiator considers receiver's S as first "ephemeral" key
            chain_key_send = None
            chain_key_recv = None

        new_client_session = ClientSession(
            root_key, chain_key_send, chain_key_recv, ephemeral_own, ephemeral_peer
        )
        self.existing_sessions[client_id] = new_client_session

    def setup_session(self, to_user_id):
        """Initiates a new session with to_user_id"""
        self.server_socket.send(b"GENS")  # GENerate Session command
        self.server_socket.send(struct.pack("!i", to_user_id))
        response = self.server_socket.recv(4)
        if response == b"FAIL":
            print("User does not exist")
            return False

        # TODO 1.1 Get Irec (done), Srec, Orec from server
        recipient_identity_key = x25519.X25519PublicKey.from_public_bytes(
            self.server_socket.recv(32)
        )
        recipient_signed_prekey = x25519.X25519PublicKey.from_public_bytes(
            self.server_socket.recv(32)
        )
        recipient_one_time_prekey = x25519.X25519PublicKey.from_public_bytes(
            self.server_socket.recv(32)
        )

        # TODO 1.1 Generate Eini (ephemeral private key of initiator)
        initiator_ephemeral_key = x25519.X25519PrivateKey.generate()

        # TODO 1.1 Compute master_secret from
        # DH(Iini, Srec), DH(Eini, Irec), DH(Eini, Srec), DH(Eini, Orec)
        master_secret: bytes = (
            self.identity_key.exchange(recipient_signed_prekey)
            + initiator_ephemeral_key.exchange(recipient_identity_key)
            + initiator_ephemeral_key.exchange(recipient_signed_prekey)
            + initiator_ephemeral_key.exchange(recipient_one_time_prekey)
        )
        print(master_secret.hex())

        # TODO 1.2 Send Eini public bytes to the other client (through server)
        self.server_socket.send(initiator_ephemeral_key.public_key().public_bytes_raw())

        # Generate new ClientSession using master_secret
        self.record_new_client_session(
            master_secret, to_user_id, recipient_signed_prekey
        )

    def setup_session_rec(self, from_user_id):
        """Receives a new session with from_user_id"""

        # TODO 1.2 Receive initiator's public keys Eini, Iini and Orec_pub
        initiator_ephemeral_key = x25519.X25519PublicKey.from_public_bytes(
            self.server_socket.recv(32)
        )
        initiator_identity_key = x25519.X25519PublicKey.from_public_bytes(
            self.server_socket.recv(32)
        )
        recipient_one_time_prekey_pub = x25519.X25519PublicKey.from_public_bytes(
            self.server_socket.recv(32)
        )

        # TODO 1.2 Get private Orec from my one_time_prekeys based on received public
        # Orec and then remove from one_time_prekeys
        recipient_one_time_prekey = None
        for prekey in self.one_time_prekeys:
            if (
                prekey.public_key().public_bytes_raw()
                == recipient_one_time_prekey_pub.public_bytes_raw()
            ):
                recipient_one_time_prekey = prekey
                self.one_time_prekeys.remove(prekey)
                break
        if recipient_one_time_prekey is None:
            raise ValueError("Matching one-time prekey not found")

        # TODO 1.2 Compute master_secret from
        # DH(Iini, Srec), DH(Eini, Irec), DH(Eini, Srec), DH(Eini, Orec)
        master_secret: bytes = (
            self.signed_prekey.exchange(initiator_identity_key)
            + self.identity_key.exchange(initiator_ephemeral_key)
            + self.signed_prekey.exchange(initiator_ephemeral_key)
            + recipient_one_time_prekey.exchange(initiator_ephemeral_key)
        )
        print(master_secret.hex())

        # Generate new ClientSession using master_secret
        self.record_new_client_session(master_secret, from_user_id)
