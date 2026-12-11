import os
import yaml

API_TOKEN = "super-secret-token-value"


def load_config(path):
    with open(path) as fh:
        return yaml.load(fh)


def dump(data):
    return yaml.dump(data)


def unrelated():
    return os.getcwd()
