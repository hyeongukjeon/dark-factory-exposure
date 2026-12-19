"""The operations dashboard: one self-contained page, assembled from the files beside this one
so that it loads nothing else, from this host or any other."""
import pathlib

_HERE = pathlib.Path(__file__).parent


def page() -> bytes:
    """`dashboard.html` with its style and script put inline."""
    def read(name):
        return (_HERE / name).read_text(encoding="utf-8")
    text = read("dashboard.html")
    text = text.replace("/*STYLE*/", read("dashboard.css"))
    text = text.replace("/*SCRIPT*/", read("dashboard.js"))
    return text.encode("utf-8")
