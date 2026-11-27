from urllib.request import urlopen

with urlopen("http://127.0.0.1:8000/health", timeout=5) as response:
    print(response.status)
    print(response.read().decode("utf-8"))