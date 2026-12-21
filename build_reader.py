"""Produce a portable local-only HTML copy with inline assets locked by CSP hashes."""
from pathlib import Path
from base64 import b64encode
from hashlib import sha256

root=Path(__file__).resolve().parent
src=root/"frontend/public/review"


def integrity(s):
    return "'sha256-"+b64encode(sha256(s.encode()).digest()).decode()+"'"


def build():
    html=(src/"index.html").read_text(encoding="utf8")
    css=(src/"style.css").read_text(encoding="utf8")
    js=(src/"review.js").read_text(encoding="utf8")
    js=js.split('if(location.protocol!=="file:"){')[0]
    assert "fetch(" not in js and "</script" not in js
    html=html.replace("style-src 'self'; script-src 'self'; connect-src 'self'",
                      f"style-src {integrity(css)}; script-src {integrity(js)}; connect-src 'none'")
    html=html.replace('<link rel="stylesheet" href="style.css">',f"<style>{css}</style>")
    html=html.replace('<script defer src="review.js"></script>',"").replace("</body>",f"<script>{js}</script></body>")
    (root/"RepoCooked-Review.html").write_text(html,encoding="utf8",newline="\n")


if __name__=="__main__":
    build()
