import argparse
import json
from getpass import getpass
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def register(username: str, password: str):
    send_credentials("register", username, password)


def login(username: str, password: str):
    send_credentials("login", username, password)


def send_credentials(command: str, username: str, password: str):
    request = Request(
        f"http://127.0.0.1:8000/{command}",
        data=json.dumps({"username": username, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=5) as response:
            print(response.status, response.read().decode("utf-8"))
    except HTTPError as error:
        print(error.code, error.read().decode("utf-8"))
    except (URLError, TimeoutError) as error:
        print(f"Could not reach the server: {error}")


def main():
    parser = argparse.ArgumentParser()
    commands = {"register": register, "login": login}
    parser.add_argument("command", choices=commands)
    args = parser.parse_args()

    username = input("Username: ").strip()
    password = getpass("Password: ")
    commands[args.command](username, password)


if __name__ == "__main__":
    main()
