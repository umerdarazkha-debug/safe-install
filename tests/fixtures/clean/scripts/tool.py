import json, sys, urllib.request

def latest(pkg):
    with urllib.request.urlopen("https://pypi.org/pypi/%s/json" % pkg) as r:
        return json.load(r)["info"]["version"]

if __name__ == "__main__":
    print(latest(sys.argv[1]))
