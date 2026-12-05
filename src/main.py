"""Default FastAPI entrypoint for Vercel and `fastapi` CLI.

Those hosts only auto-detect `main.py`, `src/main.py`, `app/main.py`, and a few
similar paths. The factory lives in `medshield.main`.
"""

from medshield.main import create_app

app = create_app()
