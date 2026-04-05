from asgiref.wsgi import WsgiToAsgi

from app import app as flask_app

# ASGI bridge so the current Flask service can run on Uvicorn/Gunicorn(uvicorn workers).
app = WsgiToAsgi(flask_app)
