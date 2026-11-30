# NAPT_INVITE_ROBUST : l'invitation est toujours creee + le lien est renvoye (email best-effort)
import secrets
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from database import get_db
from routers.users import require_admin
from email_utils import send_invitation_email, invite_link

router = APIRouter(prefix="/api/invitations", tags=["invitations"])


@router.post("")
def create_invitation(data: dict, db: Session = Depends(get_db), admin=Depends(require_admin)):
    """Admin crée une invitation. L'email est envoyé si possible, sinon le lien est renvoyé pour partage manuel."""
    from models import Invitation

    email = data.get("email")
    role = data.get("role", "user")
    if not email:
        raise HTTPException(400, "Email requis")

    old = db.query(Invitation).filter(Invitation.email == email).first()
    if old:
        db.delete(old)
        db.commit()

    token = secrets.token_urlsafe(32)
    inv = Invitation(
        email=email,
        role=role,
        token=token,
        expires_at=datetime.utcnow() + timedelta(hours=24),
        used=False
    )
    db.add(inv)
    db.commit()

    link = invite_link(token)
    email_sent = False
    email_err = ""
    try:
        send_invitation_email(email, token, role)
        email_sent = True
    except Exception as e:
        email_err = str(e)

    if email_sent:
        message = f"Invitation envoyée par email à {email}"
    else:
        message = f"Invitation créée. Email non envoyé ({email_err}). Copiez le lien ci-dessous et envoyez-le manuellement."

    return {"success": True, "email_sent": email_sent, "message": message, "link": link, "token": token}


@router.get("/{token}")
def validate_token(token: str, db: Session = Depends(get_db)):
    """Vérifie que le token est valide"""
    from models import Invitation
    inv = db.query(Invitation).filter(Invitation.token == token).first()
    if not inv:
        raise HTTPException(404, "Invitation invalide")
    if inv.used:
        raise HTTPException(400, "Invitation déjà utilisée")
    if datetime.utcnow() > inv.expires_at:
        raise HTTPException(400, "Invitation expirée")
    return {"email": inv.email, "role": inv.role}


@router.post("/{token}/accept")
def accept_invitation(token: str, data: dict, db: Session = Depends(get_db)):
    """L'utilisateur crée son compte via le token"""
    from models import Invitation, User
    from auth import hash_password

    inv = db.query(Invitation).filter(Invitation.token == token).first()
    if not inv:
        raise HTTPException(404, "Invitation invalide")
    if inv.used:
        raise HTTPException(400, "Invitation déjà utilisée")
    if datetime.utcnow() > inv.expires_at:
        raise HTTPException(400, "Invitation expirée")

    username = data.get("username", "").strip()
    password = data.get("password", "")
    if not username or not password:
        raise HTTPException(400, "Username et mot de passe requis")
    if len(password) < 6:
        raise HTTPException(400, "Mot de passe trop court (min 6 caractères)")
    if db.query(User).filter(User.username == username).first():
        raise HTTPException(400, "Ce nom d'utilisateur est déjà pris")

    user = User(
        username=username,
        email=inv.email,
        password=hash_password(password),
        role=inv.role,
        status="active"
    )
    db.add(user)
    inv.used = True
    db.commit()
    return {"success": True, "message": "Compte créé avec succès"}
