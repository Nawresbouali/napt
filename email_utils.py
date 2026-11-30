# NAPT_EMAIL_ENV : identifiants lus depuis .env (plus de mot de passe en dur dans le code)
import os, smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

def _cfg():
    env = {}
    try:
        from dotenv import dotenv_values
        env = dotenv_values(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
    except Exception:
        pass
    user  = (env.get("GMAIL_USER") or os.getenv("GMAIL_USER") or "").strip()
    pwd   = (env.get("GMAIL_APP_PASSWORD") or os.getenv("GMAIL_APP_PASSWORD") or "").strip()
    front = (env.get("FRONTEND_URL") or os.getenv("FRONTEND_URL") or "http://localhost:5173").strip()
    return user, pwd, front

def invite_link(token: str) -> str:
    _, _, front = _cfg()
    return f"{front}/invite/{token}"

def send_invitation_email(to_email: str, token: str, role: str = "user"):
    user, pwd, front = _cfg()
    if not user or not pwd:
        raise RuntimeError("SMTP non configuré (GMAIL_USER / GMAIL_APP_PASSWORD absents du .env)")

    link = f"{front}/invite/{token}"
    html = f"""
    <html>
    <body style="font-family: Arial, sans-serif; background: #f6f8fc; color: #0f172a; padding: 40px;">
      <div style="max-width: 500px; margin: auto; background: #ffffff; border-radius: 16px; padding: 32px; border: 1px solid #e8ecf5;">
        <h2 style="color: #6366f1; margin-top: 0;">Invitation N.A.P.T</h2>
        <p>Vous avez été invité(e) à rejoindre la plateforme <strong>N.A.P.T</strong> en tant que <strong>{role}</strong>.</p>
        <p>Cliquez sur le bouton ci-dessous pour créer votre compte :</p>
        <a href="{link}" style="display:inline-block; background:linear-gradient(100deg,#6366f1,#06b6d4); color:#ffffff; padding:12px 24px; border-radius:10px; text-decoration:none; font-weight:bold; margin: 16px 0;">
          Créer mon compte →
        </a>
        <p style="color:#64748b; font-size:12px; margin-top:24px;">
          Ce lien expire dans <strong>24 heures</strong>.<br>
          Si vous n'attendiez pas cette invitation, ignorez cet email.
        </p>
        <hr style="border-color:#e8ecf5; margin-top:24px;">
        <p style="color:#94a3b8; font-size:11px;">N.A.P.T — Nawres Autonomous Pentest Tool</p>
      </div>
    </body>
    </html>
    """

    msg = MIMEMultipart("alternative")
    msg["Subject"] = "Invitation à rejoindre N.A.P.T"
    msg["From"] = user
    msg["To"] = to_email
    msg.attach(MIMEText(html, "html"))

    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as server:
        server.login(user, pwd)
        server.sendmail(user, to_email, msg.as_string())
