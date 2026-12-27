from wa_client import Client

SERVER_IP = "127.0.0.1"
SERVER_PORT = 7778

if __name__ == "__main__":
    client = Client(SERVER_IP, SERVER_PORT)
    while True:
        command = input("MSG <user_id> <message>\n")
        command = command.split(" ")
        if command[0] == "MSG":
            user_id = int(command[1])
            message = " ".join(command[2:])
            client.send_message(user_id, message)
        elif command[0] == "RECV":
            message = client.recv_message()
            print(message)
