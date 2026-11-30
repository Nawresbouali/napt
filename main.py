import os
import secrets
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from database import init_db
from config import settings
from routers import auth, users, scans, audit, stats, rag, llm, reports, invitations


# ===========================================================================
# NAPT_ADMIN_SECURE — Reserve de securite #4 (compte admin par defaut publie)
# ---------------------------------------------------------------------------
# Avant : un compte "nawres / pfe2026" etait cree au 1er demarrage et
# documente dans le README -> toute installation non modifiee possedait un
# acces administrateur connu publiquement.
#
# Apres : aucun mot de passe en dur.
#   - ADMIN_USERNAME / ADMIN_PASSWORD peuvent etre definis dans .env.
#   - Si ADMIN_PASSWORD est absent, un mot de passe ALEATOIRE est genere et
#     affiche UNE SEULE FOIS dans la console a la creation du compte.
#   - Si un compte admin existe deja, on ne touche a rien.
# ===========================================================================
def _seed_admin():
    from database import SessionLocal
    from models import User
    from auth import hash_password
    db = SessionLocal()
    try:
        username = (os.getenv("ADMIN_USERNAME") or "admin").strip() or "admin"
        if db.query(User).filter(User.username == username).first():
            return  # un admin existe deja -> rien a creer

        password = (os.getenv("ADMIN_PASSWORD") or "").strip()
        generated = False
        if not password:
            password = secrets.token_urlsafe(12)
            generated = True

        db.add(User(username=username, email=f"{username}@napt.local",
                    password=hash_password(password), role="admin", status="active"))
        db.commit()

        if generated:
            print("=" * 62)
            print("  COMPTE ADMIN CREE (aucun compte admin n'existait)")
            print(f"  Identifiant : {username}")
            print(f"  Mot de passe (affiche UNE SEULE FOIS) : {password}")
            print("  -> Note-le puis change-le. Pour fixer tes propres identifiants,")
            print("     definis ADMIN_USERNAME / ADMIN_PASSWORD dans le fichier .env")
            print("=" * 62)
        else:
            print(f"Compte admin '{username}' cree depuis .env")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    _seed_admin()
    yield


app = FastAPI(title=settings.app_name, version="2.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_url, "http://localhost:3000", "http://localhost:5000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(users.router)
app.include_router(scans.router)
app.include_router(audit.router)
app.include_router(stats.router)
app.include_router(rag.router)
app.include_router(llm.router)
app.include_router(reports.router)
app.include_router(invitations.router)


@app.get("/")
def root():
    return {"app": "N.A.P.T API", "version": "2.0.0", "status": "running",
            "docs": "/docs", "redoc": "/redoc"}
