# Mapping deterministe CVE -> module Metasploit (exploitation fiable, reproche #2)
import re

CVE_TO_MSF = {
    "CVE-2017-7494": {"module": "exploit/linux/samba/is_known_pipename", "rport": 445},
    "CVE-2014-6271": {"module": "exploit/multi/http/apache_mod_cgi_bash_env_exec", "rport": 80},
    "CVE-2017-5638": {"module": "exploit/multi/http/struts2_content_type_ognl", "rport": 8080},
    "CVE-2018-7600": {"module": "exploit/unix/webapp/drupal_drupalgeddon2", "rport": 80},
    "CVE-2021-44228": {"module": "exploit/multi/http/log4shell_header_injection", "rport": 8080},
    "CVE-2017-0144": {"module": "exploit/windows/smb/ms17_010_eternalblue", "rport": 445},
    "CVE-2019-0708": {"module": "exploit/windows/rdp/cve_2019_0708_bluekeep_rce", "rport": 3389},

    # --- Cibles de validation supplementaires (plan de test PFE) ---
    # Redis (Vulhub CVE-2022-0543) : evasion du bac a sable Lua -> RCE
    "CVE-2022-0543": {"module": "exploit/linux/redis/redis_debian_sandbox_escape", "rport": 6379},
    # Metasploitable 2 : vsftpd 2.3.4 (backdoor auto, shell root sans payload)
    "CVE-2011-2523": {"module": "exploit/unix/ftp/vsftpd_234_backdoor", "rport": 21},
    # Metasploitable 2 : UnrealIRCd 3.2.8.1 (backdoor)
    "CVE-2010-2075": {"module": "exploit/unix/irc/unreal_ircd_3281_backdoor", "rport": 6667,
                      "payload": "cmd/unix/bind_perl"},
    # Metasploitable 2 : Samba 3.0.20 "username map script"
    "CVE-2007-2447": {"module": "exploit/multi/samba/usermap_script", "rport": 139,
                      "payload": "cmd/unix/bind_netcat"},
}


# ===========================================================================
# NAPT_MSF_VALIDATE — Reserve de securite #1 (injection de commandes)
# ---------------------------------------------------------------------------
# Quand une CVE n'est pas dans la table ci-dessus, le module vient du LLM.
# Le prompt est en partie alimente par la banniere du service scanne : une
# fausse cible pourrait donc faire renvoyer au LLM un texte piege du type
#   "exploit/multi/handler; set payload ...; <commande malveillante>"
# qui, envoye tel quel a notre VRAI msfconsole, s'executerait sur l'auditeur.
#
# Regle : on n'accepte JAMAIS de texte libre. Un module valide est uniquement
# un chemin Metasploit compose de [a-z0-9_] et de '/', avec au moins 2
# segments apres le prefixe (ex: exploit/linux/samba/is_known_pipename).
# Tout espace, ';', '`', '|', '&', '$', retour-ligne... fait echouer la regex
# -> le module est refuse et aucune exploitation n'est lancee.
# ===========================================================================
_MODULE_RE = re.compile(r"^(exploit|auxiliary)/[a-z0-9_]+(?:/[a-z0-9_]+)+$")


def is_safe_module(module: str) -> bool:
    """True seulement si 'module' est un chemin de module Metasploit sur et plausible.
    Rejette tout texte libre ou caractere de shell (anti-injection)."""
    if not module or len(module) > 120:
        return False
    return _MODULE_RE.match(module) is not None


def get_msf_module(cve_id, llm_call=None, context=""):
    """Choisit le module Metasploit : 1) mapping fiable, 2) sinon suggestion LLM VALIDEE.
    Retourne (module, rport, source) ou source vaut 'mapping' | 'llm' | 'rejected' | 'none'."""
    if cve_id in CVE_TO_MSF:
        return CVE_TO_MSF[cve_id]["module"], CVE_TO_MSF[cve_id].get("rport"), "mapping"

    if llm_call:
        raw = llm_call(
            "You are a Metasploit expert. Reply with ONLY the module path, nothing else.",
            f"CVE: {cve_id}. {context}. Give the best Metasploit module path.",
        )
        # 1) on ne garde que la 1re ligne, sans guillemets ni backticks
        raw = (raw or "").strip().split("\n")[0].strip()
        raw = raw.replace("`", "").replace('"', "").replace("'", "").strip()
        # 2) on ne garde QUE le 1er mot : tout ce qui suit un espace est jete
        #    (ainsi "exploit/x ; commande" devient "exploit/x", jamais la commande)
        parts = raw.split()
        raw = parts[0] if parts else ""
        # 3) validation stricte contre la forme d'un vrai chemin de module
        if is_safe_module(raw):
            return raw, None, "llm"
        # texte libre / suspect -> on REFUSE (pas d'exploitation sur suggestion douteuse)
        return None, None, "rejected"

    return None, None, "none"


def get_msf_payload(cve_id):
    """Payload specifique a definir pour ce module (None = payload par defaut du module)."""
    entry = CVE_TO_MSF.get(cve_id)
    return entry.get("payload") if entry else None
