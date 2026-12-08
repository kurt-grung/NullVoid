"""Vercel entrypoint: Vercel looks for a FastAPI `app` in app.py; the scorer lives in serve.py."""
from serve import app  # noqa: F401
