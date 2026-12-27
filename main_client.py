from wa_client import Client

SERVER_IP = '127.0.0.1'
SERVER_PORT = 7778

if __name__ == '__main__':
    c = Client(SERVER_IP, SERVER_PORT)
    while True:
        cmd = input('MSG <user_id> <message>\n')
        cmd = cmd.split(" ")
        if cmd[0] == "MSG":
            user_id = int(cmd[1])
            msg = " ".join(cmd[2:])
            c.send_message(user_id, msg)
        elif cmd[0] == "RECV":
            msg = c.recv_message()
            print(msg)
