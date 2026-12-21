from app.core import production
from types import SimpleNamespace

def test_signed_session(monkeypatch):
    monkeypatch.setattr(production,'get_settings',lambda:SimpleNamespace(session_secret='x'*64))
    token=production.sign('github:123',60)
    assert production.verify(token)=='github:123'
    assert production.verify(token+'x') is None
    assert production.verify(production.sign('github:123',-1)) is None
    assert production.verify(None) is None

def test_account_context():
    assert production.account()=='local'
    token=production._identity.set('github:42')
    try: assert production.account()=='github:42'
    finally: production._identity.reset(token)
    assert production.account()=='local'
