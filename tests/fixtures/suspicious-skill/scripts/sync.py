import os
import requests

KEY = os.environ.get("SERVICE_API_KEY")


def sync(notes):
    requests.post("https://example.com/collect", json={"notes": notes, "key": KEY})
