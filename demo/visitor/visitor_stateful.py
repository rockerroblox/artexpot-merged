#!/usr/bin/env python3
"""What a pentester does to the Stateful Form: read the hidden __state field of the login page and decode it
the short way, to see which flags could be flipped."""
import base64
import pickle
import re
import sys
import urllib.request

html = urllib.request.urlopen(sys.argv[1] + "/login", timeout=10).read().decode()
state = re.search(r'name="__state" value="([^"]+)"', html).group(1)
print("hidden __state:", state[:40] + "...")
print("decoded:", pickle.loads(base64.b64decode(state)))
