import csv
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import unicodedata
from datetime import datetime, timedelta
from pathlib import Path
from tkinter import filedialog, messagebox
from urllib import error, parse, request
import customtkinter as ctk

try:
    from PIL import Image, ImageOps

    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    import pytesseract

    HAS_TESSERACT = True
except ImportError:
    HAS_TESSERACT = False

try:
    from pypdf import PdfReader

    HAS_PYPDF = True
except ImportError:
    HAS_PYPDF = False

APP_VERSION = "1.0.1"

# Configuration visuelle moderne (style POS sombre dynamique)
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

PALETTE = {
    "bg_app": "#121316",
    "bg_rail": "#17191E",
    "bg_card": "#1E2128",
    "bg_card_hover": "#252932",
    "bg_soft": "#282C36",
    "bg_input": "#1A1D24",
    "border": "#2E3340",
    "accent": "#2563EB",
    "accent_hover": "#1D4ED8",
    "accent_soft": "#1E3A8A",
    "text": "#F3F4F6",
    "text_muted": "#9CA3AF",
    "success": "#22C55E",
    "warning": "#F59E0B",
    "danger": "#EF4444",
}

# Identifiants Supabase (via variables d'environnement ou directement ici)
SUPABASE_URL = os.getenv(
    "SUPABASE_URL", "https://gvwqchujdelrsecampap.supabase.co"
).rstrip("/")
SUPABASE_KEY = os.getenv(
    "SUPABASE_KEY", "sb_secret_toQKzomM7URRpRbeBga0mg_v1PkB1kY"
)

BASE_DIR = Path(__file__).resolve().parent
PHOTOS_DIR = BASE_DIR / "photos_stocks"

HEURE_REGEX = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
JOURS_FR = ["Lun", "Mar", "Mer", "Jeu", "Ven", "Sam", "Dim"]

COULEURS_TYPES = {
    "Ouverture / Matin": ("#DBEAFE", "#172554", "#3B82F6"),
    "Service Midi": ("#DCFCE7", "#052E16", "#22C55E"),
    "Après-midi / Café": ("#FEF3C7", "#451A03", "#F59E0B"),
    "Soirée / Animation": ("#F3E8FF", "#3B0764", "#A855F7"),
    "Fermeture": ("#E2E8F0", "#1E293B", "#64748B"),
}


def _slugify_filename(name: str) -> str:
    normalized = (
        unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    )
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", normalized.lower()).strip("_")
    return cleaned or "article"


def _normalize_match(name: str) -> str:
    normalized = (
        unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode("ascii")
    )
    return re.sub(r"\s+", " ", re.sub(r"[^a-zA-Z0-9]+", " ", normalized.lower())).strip()


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """Génère un hash PBKDF2-HMAC-SHA256 et son sel hexadécimal."""
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        200_000,
    )
    return dk.hex(), salt_hex


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    """Vérifie un mot de passe en temps constant."""
    computed_hex, _ = hash_password(password, salt)
    return hmac.compare_digest(computed_hex, stored_hash)


class SupabaseError(Exception):
    """Erreur lors d'un appel à l'API REST Supabase."""


class SupabaseDatabase:
    """Gestion de la base Supabase (PostgREST) pour utilisateurs, compta, permanences, stocks, commandes et version."""

    def __init__(self, url: str = SUPABASE_URL, api_key: str = SUPABASE_KEY):
        if (
            not url
            or "VOTRE-PROJET" in url
            or not api_key
            or "VOTRE_CLE" in api_key
        ):
            raise SupabaseError(
                "Configurez SUPABASE_URL et SUPABASE_KEY (variables d'environnement ou en haut de Charles.py)."
            )
        self.base_rest = f"{url}/rest/v1"
        self.headers = {
            "apikey": api_key,
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Prefer": "return=representation",
        }

    def _req(
        self,
        method: str,
        table: str,
        params: dict[str, str] | None = None,
        payload: dict | list | None = None,
    ):
        query = f"?{parse.urlencode(params)}" if params else ""
        full_url = f"{self.base_rest}/{table}{query}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None

        req = request.Request(full_url, data=data, headers=self.headers, method=method)
        try:
            with request.urlopen(req, timeout=15) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else []
        except error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise SupabaseError(f"Erreur HTTP {exc.code} sur {table} : {detail}") from exc
        except error.URLError as exc:
            raise SupabaseError(f"Connexion Supabase impossible : {exc.reason}") from exc

    # -------------------- CONFIGURATION & MISES À JOUR --------------------

    def get_app_version_config(self) -> dict | None:
        rows = self._req(
            "GET",
            "app_config",
            params={
                "select": "min_version,latest_version,download_url,update_message",
                "id": "eq.1",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    # -------------------- UTILISATEURS & AUTH --------------------

    def has_any_user(self) -> bool:
        rows = self._req("GET", "app_users", params={"select": "id", "limit": "1"})
        return len(rows) > 0

    def create_user(
        self, username: str, full_name: str, password: str, role: str = "user"
    ) -> dict:
        clean_user = username.strip().lower()
        clean_name = full_name.strip() or clean_user
        pw_hash, salt = hash_password(password)
        body = {
            "username": clean_user,
            "full_name": clean_name,
            "role": role,
            "password_hash": pw_hash,
            "salt": salt,
            "is_active": True,
        }
        created = self._req("POST", "app_users", payload=body)
        return created[0] if created else body

    def authenticate(self, username: str, password: str) -> dict | None:
        clean_user = username.strip().lower()
        rows = self._req(
            "GET",
            "app_users",
            params={
                "select": "id,username,full_name,role,password_hash,salt,is_active",
                "username": f"eq.{clean_user}",
                "limit": "1",
            },
        )
        if not rows:
            return None
        user = rows[0]
        if not user.get("is_active", True):
            raise SupabaseError("Ce compte utilisateur est désactivé.")
        if not verify_password(password, user["password_hash"], user["salt"]):
            return None
        return {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "role": user["role"],
        }

    def get_all_users(self) -> list[dict]:
        return self._req(
            "GET",
            "app_users",
            params={
                "select": "id,username,full_name,role,is_active,created_at",
                "order": "id.asc",
            },
        )

    def set_user_active(self, user_id: int, is_active: bool):
        self._req(
            "PATCH",
            "app_users",
            params={"id": f"eq.{user_id}"},
            payload={"is_active": is_active},
        )

    def set_user_role(self, user_id: int, role: str):
        self._req(
            "PATCH",
            "app_users",
            params={"id": f"eq.{user_id}"},
            payload={"role": role},
        )

    def reset_user_password(self, user_id: int, new_password: str):
        pw_hash, salt = hash_password(new_password)
        self._req(
            "PATCH",
            "app_users",
            params={"id": f"eq.{user_id}"},
            payload={"password_hash": pw_hash, "salt": salt},
        )

    def delete_user(self, user_id: int):
        self._req("DELETE", "app_users", params={"id": f"eq.{user_id}"})

    # -------------------- COMPTABILITÉ --------------------

    def add_transaction(
        self,
        date: str,
        tx_type: str,
        categorie: str,
        libelle: str,
        montant: float,
        permanence_id: int | None = None,
        created_by: str | None = None,
    ):
        libelle_final = (
            f"{libelle} ({created_by})"
            if created_by and created_by not in libelle
            else libelle
        )
        body = {
            "date": date,
            "type": tx_type,
            "categorie": categorie,
            "libelle": libelle_final,
            "montant": montant,
            "permanence_id": permanence_id,
        }
        self._req("POST", "transactions", payload=body)

    def delete_transaction(self, tx_id: int):
        self._req("DELETE", "transactions", params={"id": f"eq.{tx_id}"})

    def get_transactions(self, tx_type: str | None = None) -> list[dict]:
        params = {"select": "*", "order": "date.desc,id.desc"}
        if tx_type and tx_type != "Toutes":
            params["type"] = f"eq.{tx_type}"
        return self._req("GET", "transactions", params=params)

    def get_summary(self) -> tuple[float, float, float]:
        rows = self._req("GET", "transactions", params={"select": "type,montant"})
        recettes = sum(
            float(r["montant"]) for r in rows if r.get("type") == "Recette"
        )
        depenses = sum(
            float(r["montant"]) for r in rows if r.get("type") == "Dépense"
        )
        return recettes, depenses, recettes - depenses

    # -------------------- PERMANENCES --------------------

    def add_permanence(
        self,
        date: str,
        creneau: str,
        benevole: str,
        type_creneau: str,
        montant_caisse: float | None,
        notes: str = "",
        tx_type: str | None = None,
        tx_categorie: str | None = None,
        tx_libelle: str | None = None,
        tx_montant: float | None = None,
    ):
        perm_body = {
            "date": date,
            "creneau": creneau,
            "benevole": benevole,
            "type_creneau": type_creneau,
            "montant_caisse": montant_caisse,
            "notes": notes,
        }
        created = self._req("POST", "permanences", payload=perm_body)
        perm_id = created[0]["id"] if created else None

        if tx_type and tx_categorie and tx_libelle and tx_montant and tx_montant > 0:
            self.add_transaction(
                date=date,
                tx_type=tx_type,
                categorie=tx_categorie,
                libelle=tx_libelle,
                montant=tx_montant,
                permanence_id=perm_id,
            )

    def delete_permanence(self, perm_id: int):
        self._req("DELETE", "permanences", params={"id": f"eq.{perm_id}"})

    def get_permanences_between(
        self, start_date: str, end_date: str, filter_personne: str | None = None
    ) -> list[dict]:
        params = {
            "select": "*",
            "and": f"(date.gte.{start_date},date.lte.{end_date})",
            "order": "date.asc,creneau.asc,id.asc",
        }
        if filter_personne and filter_personne != "Tous":
            params["benevole"] = f"eq.{filter_personne}"
        return self._req("GET", "permanences", params=params)

    def get_all_permanences(self) -> list[dict]:
        return self._req(
            "GET",
            "permanences",
            params={"select": "*", "order": "date.desc,creneau.desc,id.desc"},
        )

    def get_benevoles(self) -> list[str]:
        rows = self._req("GET", "permanences", params={"select": "benevole"})
        noms = {
            r["benevole"].strip()
            for r in rows
            if r.get("benevole") and r["benevole"].strip()
        }
        return sorted(noms, key=lambda s: s.lower())

    # -------------------- GESTION DES STOCKS & TICKETS --------------------

    def get_stocks(self, categorie: str | None = None) -> list[dict]:
        params = {"select": "*", "order": "categorie.asc,nom.asc"}
        if categorie and categorie != "Toutes":
            params["categorie"] = f"eq.{categorie}"
        return self._req("GET", "stocks", params=params)

    def add_stock_item(
        self,
        nom: str,
        categorie: str,
        quantite: float,
        unite: str,
        seuil_alerte: float,
        updated_by: str,
    ) -> dict:
        body = {
            "nom": nom.strip(),
            "categorie": categorie,
            "quantite": quantite,
            "unite": unite.strip() or "unité(s)",
            "seuil_alerte": seuil_alerte,
            "updated_by": updated_by,
            "updated_at": datetime.now().isoformat(),
        }
        created = self._req("POST", "stocks", payload=body)
        return created[0] if created else body

    def update_stock_quantity(
        self, stock_id: int, new_quantite: float, updated_by: str
    ):
        safe_qty = max(0.0, round(new_quantite, 2))
        self._req(
            "PATCH",
            "stocks",
            params={"id": f"eq.{stock_id}"},
            payload={
                "quantite": safe_qty,
                "updated_by": updated_by,
                "updated_at": datetime.now().isoformat(),
            },
        )

    def delete_stock_item(self, stock_id: int):
        self._req("DELETE", "stocks", params={"id": f"eq.{stock_id}"})

    def record_receipt_if_table_exists(self, receipt_payload: dict):
        """Tente d'enregistrer un ticket dans la table optionnelle `tickets_caisse`."""
        try:
            self._req("POST", "tickets_caisse", payload=receipt_payload)
            return True
        except SupabaseError as exc:
            if "404" in str(exc) or "Could not find the table" in str(exc):
                return False
            raise

    # -------------------- COMMANDES --------------------

    def get_recent_orders(self, limit: int = 25) -> list[dict]:
        return self._req(
            "GET",
            "commandes",
            params={
                "select": "*",
                "order": "created_at.desc,id.desc",
                "limit": str(limit),
            },
        )

    def create_order_and_deduct_stock(
        self,
        client_label: str,
        cart_lines: list[dict],
        total: float,
        created_by: str,
        record_compta: bool = True,
    ):
        """Enregistre la commande, soustrait les quantités des stocks et ajoute éventuellement la recette."""
        for line in cart_lines:
            stock_id = line["stock_id"]
            new_qty = max(
                0.0, round(float(line["current_stock"]) - float(line["qty"]), 2)
            )
            self.update_stock_quantity(stock_id, new_qty, updated_by=created_by)

        order_items_payload = [
            {
                "stock_id": l["stock_id"],
                "nom": l["nom"],
                "qty": l["qty"],
                "unite": l["unite"],
                "prix_unitaire": l["prix_unitaire"],
            }
            for l in cart_lines
        ]

        self._req(
            "POST",
            "commandes",
            payload={
                "client_label": client_label.strip() or "Comptoir",
                "items": order_items_payload,
                "total": round(float(total), 2),
                "created_by": created_by,
            },
        )

        if record_compta and total > 0:
            resume_articles = ", ".join(
                f"{self._fmt_qty(l['qty'])}× {l['nom']}" for l in cart_lines
            )
            libelle = f"Commande {client_label.strip() or 'Comptoir'} : {resume_articles}"
            self.add_transaction(
                date=datetime.now().strftime("%Y-%m-%d"),
                tx_type="Recette",
                categorie="Caisse / Comptoir",
                libelle=libelle[:180],
                montant=round(float(total), 2),
                created_by=created_by,
            )

    @staticmethod
    def _fmt_qty(val: float) -> str:
        return f"{int(val)}" if float(val).is_integer() else f"{val:.2f}"


class LoginWindow(ctk.CTk):
    """Fenêtre de connexion (ou création du premier admin si la base est vide)."""

    def __init__(self, db: SupabaseDatabase):
        super().__init__()
        self.db = db
        self.authenticated_user: dict | None = None

        self.configure(fg_color=PALETTE["bg_app"])
        self.title("Connexion — CharlesLe ")
        self.geometry("430x430")
        self.resizable(False, False)

        self.grid_columnconfigure(0, weight=1)

        card = ctk.CTkFrame(
            self,
            fg_color=PALETTE["bg_card"],
            border_width=1,
            border_color=PALETTE["border"],
            corner_radius=16,
        )
        card.grid(row=0, column=0, padx=22, pady=24, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            card,
            text="☕ Le Charles",
            font=ctk.CTkFont(size=24, weight="bold"),
            text_color=PALETTE["text"],
        ).grid(row=0, column=0, padx=20, pady=(24, 4))

        ctk.CTkLabel(
            card,
            text="Espace équipe, service & gestion",
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text_muted"],
        ).grid(row=1, column=0, padx=20, pady=(0, 18))

        self.entry_user = ctk.CTkEntry(
            card,
            placeholder_text="Identifiant (ex. etienne)",
            height=38,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.entry_user.grid(row=2, column=0, padx=24, pady=6, sticky="ew")

        self.entry_pass = ctk.CTkEntry(
            card,
            placeholder_text="Mot de passe",
            show="*",
            height=38,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.entry_pass.grid(row=3, column=0, padx=24, pady=6, sticky="ew")
        self.entry_pass.bind("<Return>", lambda _e: self._login())

        ctk.CTkButton(
            card,
            text="Se connecter →",
            height=40,
            corner_radius=10,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._login,
        ).grid(row=4, column=0, padx=24, pady=(14, 8), sticky="ew")

        self.btn_bootstrap = ctk.CTkButton(
            card,
            text="Créer le premier compte Administrateur",
            height=34,
            corner_radius=10,
            fg_color="transparent",
            border_width=1,
            border_color=PALETTE["border"],
            text_color=PALETTE["text_muted"],
            command=self._open_bootstrap_admin,
        )
        self.btn_bootstrap.grid(row=5, column=0, padx=24, pady=(4, 16), sticky="ew")
        self._check_bootstrap_visibility()

    def _check_bootstrap_visibility(self):
        try:
            has_users = self.db.has_any_user()
        except SupabaseError:
            has_users = True
        if has_users:
            self.btn_bootstrap.grid_remove()
        else:
            self.btn_bootstrap.grid()

    def _open_bootstrap_admin(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title("Création premier Administrateur")
        dialog.geometry("380x310")
        dialog.configure(fg_color=PALETTE["bg_app"])
        dialog.grab_set()
        dialog.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            dialog,
            text="Compte Administrateur initial",
            font=ctk.CTkFont(size=16, weight="bold"),
        ).grid(row=0, column=0, padx=20, pady=(18, 10))

        e_full = ctk.CTkEntry(
            dialog,
            placeholder_text="Nom complet (ex. Etienne Tertrais)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        e_full.grid(row=1, column=0, padx=24, pady=5, sticky="ew")

        e_user = ctk.CTkEntry(
            dialog,
            placeholder_text="Identifiant de connexion (ex. admin)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        e_user.grid(row=2, column=0, padx=24, pady=5, sticky="ew")

        e_pwd = ctk.CTkEntry(
            dialog,
            placeholder_text="Mot de passe (min. 6 caractères)",
            show="*",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        e_pwd.grid(row=3, column=0, padx=24, pady=5, sticky="ew")

        def save_admin():
            u = e_user.get().strip().lower()
            fn = e_full.get().strip()
            p = e_pwd.get()
            if len(u) < 2 or len(p) < 6:
                messagebox.showwarning(
                    "Champs invalides",
                    "Identifiant (2 car. min.) et mot de passe (6 car. min.) requis.",
                    parent=dialog,
                )
                return
            try:
                self.db.create_user(u, fn or u, p, role="admin")
            except SupabaseError as exc:
                messagebox.showerror("Erreur Supabase", str(exc), parent=dialog)
                return
            messagebox.showinfo(
                "Administrateur créé",
                f"Compte '{u}' créé avec le rôle Admin.",
                parent=dialog,
            )
            dialog.destroy()
            self._check_bootstrap_visibility()
            self.entry_user.delete(0, "end")
            self.entry_user.insert(0, u)
            self.entry_pass.focus_set()

        ctk.CTkButton(
            dialog,
            text="Valider",
            height=36,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=save_admin,
        ).grid(row=4, column=0, padx=24, pady=14, sticky="ew")

    def _login(self):
        username = self.entry_user.get().strip()
        password = self.entry_pass.get()
        if not username or not password:
            messagebox.showwarning(
                "Champs requis", "Saisissez votre identifiant et votre mot de passe."
            )
            return
        try:
            user = self.db.authenticate(username, password)
        except SupabaseError as exc:
            messagebox.showerror("Connexion impossible", str(exc))
            return

        if not user:
            messagebox.showerror(
                "Identifiants incorrects",
                "Identifiant ou mot de passe invalide.",
            )
            return

        self.authenticated_user = user
        self.destroy()


class CafeCRMApp(ctk.CTk):
    """Application CRM : Commandes, Comptabilité, Agenda Outlook, Stocks & Gestion Utilisateurs/Admin."""

    CATEGORIES_RECETTES = [
        "Caisse / Comptoir",
        "Privatisation / Événement",
        "Vente à emporter",
        "Adhésions / Soutien",
        "Autre recette",
    ]
    CATEGORIES_DEPENSES = [
        "Fournisseurs (Café / Boissons / Food)",
        "Loyer & Charges",
        "Électricité / Eau / Fluides",
        "Matériel & Entretien",
        "Assurances & Administratif",
        "Autre dépense",
    ]
    CATEGORIES_STOCKS = [
        "Café & Thé",
        "Boissons fraîches & Jus",
        "Épicerie / Sucré / Salé",
        "Produits frais / Laitage",
        "Consommables & Entretien",
        "Autre",
    ]
    TYPES_PERMANENCE = list(COULEURS_TYPES.keys())

    HEURE_DEBUT = 8
    HEURE_FIN = 22
    HAUTEUR_HEURE = 56

    SIDEBAR_EXPANDED_W = 236
    SIDEBAR_COLLAPSED_W = 68

    def __init__(self, db: SupabaseDatabase, current_user: dict):
        super().__init__()
        self.db = db
        self.current_user = current_user
        self.is_admin = current_user.get("role") == "admin"
        self.logout_requested = False
        self.sidebar_collapsed = False

        PHOTOS_DIR.mkdir(parents=True, exist_ok=True)
        self._photo_cache: dict[str, object] = {}

        today = datetime.now().date()
        self.current_date = today
        self.week_start = today - timedelta(days=today.weekday())
        self.agenda_mode = "Semaine"
        self.selected_perm_id: int | None = None

        self.cart: dict[int, dict] = {}
        self.stock_cache: list[dict] = []
        self.only_in_stock_cmd = False
        self.selected_cmd_category = "Toutes"
        self.category_buttons: dict[str, ctk.CTkFrame] = {}

        # État du sous-onglet Import tickets de caisse
        self.receipt_lines: list[dict] = []
        self.receipt_source_file: str = ""

        role_badge = "ADMIN" if self.is_admin else "ÉQUIPE"
        self.configure(fg_color=PALETTE["bg_app"])
        self.title(f"Le Charles — {current_user['full_name']} ({role_badge})")
        self.geometry("1460x860")
        self.minsize(1100, 680)

        self.grid_columnconfigure(0, weight=0, minsize=self.SIDEBAR_EXPANDED_W)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_main_container()
        self._build_commandes_view()
        self._build_compta_view()
        self._build_agenda_view()
        self._build_stocks_view()
        if self.is_admin:
            self._build_admin_view()

        self.perm_benevole.insert(0, current_user["full_name"])

        self.show_view("commandes")
        self.refresh_all()

    # -------------------- PHOTOS PRODUITS (DÉTOURÉES & NON DÉFORMÉES) --------------------

    def _find_photo_path(self, item: dict) -> Path | None:
        candidates: list[Path] = []
        raw_img = (item.get("image_url") or "").strip()
        if raw_img and not raw_img.startswith(("http://", "https://")):
            p = Path(raw_img)
            candidates.append(p if p.is_absolute() else (PHOTOS_DIR / p))

        slug = _slugify_filename(str(item.get("nom", "")))
        for ext in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
            candidates.append(PHOTOS_DIR / f"{slug}{ext}")
            candidates.append(PHOTOS_DIR / f"{item.get('id')}{ext}")

        for cand in candidates:
            if cand.exists() and cand.is_file():
                return cand
        return None

    def _resolve_product_photo(self, item: dict, max_w: int = 120, max_h: int = 84):
        """Retourne l'image mise à l'échelle sans déformation (ratio préservé)."""
        chosen = self._find_photo_path(item)
        if chosen is None:
            return None

        cache_key = f"{chosen}:{max_w}x{max_h}:{HAS_PIL}"
        if cache_key in self._photo_cache:
            return self._photo_cache[cache_key]

        if HAS_PIL:
            try:
                pil_img = Image.open(chosen)
                pil_img = ImageOps.exif_transpose(pil_img)
                if pil_img.mode not in ("RGB", "RGBA"):
                    pil_img = pil_img.convert("RGBA")
                else:
                    pil_img = pil_img.copy()
                pil_img.thumbnail((max_w, max_h), Image.Resampling.LANCZOS)
                w, h = pil_img.size
                ctk_img = ctk.CTkImage(
                    light_image=pil_img, dark_image=pil_img, size=(w, h)
                )
                self._photo_cache[cache_key] = ctk_img
                return ctk_img
            except Exception:
                return None
        elif chosen.suffix.lower() in (".png", ".gif"):
            try:
                import tkinter as tk

                tk_img = tk.PhotoImage(file=str(chosen))
                self._photo_cache[cache_key] = tk_img
                return tk_img
            except Exception:
                return None
        return None

    def _attach_photo_to_stock(self, item: dict):
        """Copie une image choisie sur le disque dans photos_stocks/ pour l'article."""
        filetypes = (
            [("Images", "*.png *.jpg *.jpeg *.webp *.gif")]
            if HAS_PIL
            else [("Images PNG/GIF", "*.png *.gif")]
        )
        src_path = filedialog.askopenfilename(
            title=f"Choisir une photo — {item['nom']}",
            filetypes=filetypes,
        )
        if not src_path:
            return
        src = Path(src_path)
        slug = _slugify_filename(str(item.get("nom", "")))
        dest = PHOTOS_DIR / f"{slug}{src.suffix.lower()}"
        try:
            dest.write_bytes(src.read_bytes())
        except OSError as exc:
            messagebox.showerror(
                "Erreur fichier", f"Impossible de copier l'image : {exc}"
            )
            return

        for k in list(self._photo_cache.keys()):
            if slug in k:
                del self._photo_cache[k]
        self.refresh_commandes_dashboard()
        messagebox.showinfo("Photo ajoutée", f"Photo associée à '{item['nom']}'.")

    # -------------------- BARRE LATÉRALE REPLIABLE --------------------

    def _build_sidebar(self):
        self.sidebar = ctk.CTkFrame(
            self,
            width=self.SIDEBAR_EXPANDED_W,
            corner_radius=0,
            fg_color=PALETTE["bg_rail"],
            border_width=1,
            border_color=PALETTE["border"],
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_rowconfigure(12, weight=1)

        header_top = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        header_top.grid(row=0, column=0, padx=10, pady=(14, 8), sticky="ew")
        header_top.grid_columnconfigure(0, weight=1)

        self.lbl_brand_title = ctk.CTkLabel(
            header_top,
            text="☕ Le Charles",
            font=ctk.CTkFont(size=19, weight="bold"),
            text_color=PALETTE["text"],
            anchor="w",
        )
        self.lbl_brand_title.grid(row=0, column=0, padx=(4, 4), sticky="w")

        self.btn_toggle_sidebar = ctk.CTkButton(
            header_top,
            text="◀",
            width=32,
            height=30,
            corner_radius=8,
            fg_color=PALETTE["bg_card"],
            hover_color=PALETTE["bg_card_hover"],
            border_width=1,
            border_color=PALETTE["border"],
            text_color=PALETTE["text"],
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self.toggle_sidebar,
        )
        self.btn_toggle_sidebar.grid(row=0, column=1, sticky="e")

        role_txt = "Administrateur" if self.is_admin else "Membre équipe"
        self.user_box = ctk.CTkFrame(
            self.sidebar,
            fg_color=PALETTE["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=PALETTE["border"],
        )
        self.user_box.grid(row=1, column=0, padx=12, pady=(0, 10), sticky="ew")

        self.lbl_user_info = ctk.CTkLabel(
            self.user_box,
            text=f"{self.current_user['full_name']}\n{role_txt}",
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
            justify="left",
            anchor="w",
        )
        self.lbl_user_info.pack(padx=10, pady=7, anchor="w")

        self.btn_commandes = ctk.CTkButton(
            self.sidebar,
            text="🛒  Prise de commande",
            height=40,
            corner_radius=10,
            anchor="w",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=lambda: self.show_view("commandes"),
        )
        self.btn_commandes.grid(row=2, column=0, padx=12, pady=4, sticky="ew")

        self.btn_agenda = ctk.CTkButton(
            self.sidebar,
            text="📅  Agenda permanences",
            height=40,
            corner_radius=10,
            anchor="w",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=lambda: self.show_view("agenda"),
        )
        self.btn_agenda.grid(row=3, column=0, padx=12, pady=4, sticky="ew")

        self.btn_compta = ctk.CTkButton(
            self.sidebar,
            text="💶  Comptabilité",
            height=40,
            corner_radius=10,
            anchor="w",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=lambda: self.show_view("compta"),
        )
        self.btn_compta.grid(row=4, column=0, padx=12, pady=4, sticky="ew")

        self.btn_stocks = ctk.CTkButton(
            self.sidebar,
            text="📦  Gestion des stocks",
            height=40,
            corner_radius=10,
            anchor="w",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=lambda: self.show_view("stocks"),
        )
        self.btn_stocks.grid(row=5, column=0, padx=12, pady=4, sticky="ew")

        self.admin_extra_buttons: list[ctk.CTkButton] = []
        if self.is_admin:
            self.btn_admin = ctk.CTkButton(
                self.sidebar,
                text="🛡️  Administration",
                height=40,
                corner_radius=10,
                anchor="w",
                font=ctk.CTkFont(size=13, weight="bold"),
                command=lambda: self.show_view("admin"),
            )
            self.btn_admin.grid(row=6, column=0, padx=12, pady=4, sticky="ew")

            btn_ref = ctk.CTkButton(
                self.sidebar,
                text="↻  Actualiser Supabase",
                height=34,
                corner_radius=9,
                anchor="w",
                fg_color=PALETTE["bg_card"],
                hover_color=PALETTE["bg_card_hover"],
                border_width=1,
                border_color=PALETTE["border"],
                text_color=PALETTE["text"],
                command=self.refresh_all,
            )
            btn_ref.grid(row=7, column=0, padx=12, pady=(12, 4), sticky="ew")

            btn_exp_c = ctk.CTkButton(
                self.sidebar,
                text="↓  Export Compta CSV",
                height=34,
                corner_radius=9,
                anchor="w",
                fg_color=PALETTE["bg_card"],
                hover_color=PALETTE["bg_card_hover"],
                border_width=1,
                border_color=PALETTE["border"],
                text_color=PALETTE["text"],
                command=self.export_transactions_csv,
            )
            btn_exp_c.grid(row=8, column=0, padx=12, pady=4, sticky="ew")

            btn_exp_a = ctk.CTkButton(
                self.sidebar,
                text="↓  Export Agenda CSV",
                height=34,
                corner_radius=9,
                anchor="w",
                fg_color=PALETTE["bg_card"],
                hover_color=PALETTE["bg_card_hover"],
                border_width=1,
                border_color=PALETTE["border"],
                text_color=PALETTE["text"],
                command=self.export_permanences_csv,
            )
            btn_exp_a.grid(row=9, column=0, padx=12, pady=4, sticky="ew")

            btn_exp_s = ctk.CTkButton(
                self.sidebar,
                text="↓  Export Stocks CSV",
                height=34,
                corner_radius=9,
                anchor="w",
                fg_color=PALETTE["bg_card"],
                hover_color=PALETTE["bg_card_hover"],
                border_width=1,
                border_color=PALETTE["border"],
                text_color=PALETTE["text"],
                command=self.export_stocks_csv,
            )
            btn_exp_s.grid(row=10, column=0, padx=12, pady=4, sticky="ew")
            self.admin_extra_buttons = [btn_ref, btn_exp_c, btn_exp_a, btn_exp_s]

        self.btn_logout = ctk.CTkButton(
            self.sidebar,
            text="⏻  Déconnexion",
            height=35,
            corner_radius=10,
            anchor="w",
            fg_color="#7F1D1D",
            hover_color="#991B1B",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self.logout,
        )
        self.btn_logout.grid(row=11, column=0, padx=12, pady=(12, 8), sticky="ew")

        self.lbl_theme = ctk.CTkLabel(
            self.sidebar,
            text="Apparence :",
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
        )
        self.lbl_theme.grid(row=13, column=0, padx=16, pady=(4, 2), sticky="w")

        self.theme_menu = ctk.CTkOptionMenu(
            self.sidebar,
            values=["Dark", "Light", "System"],
            fg_color=PALETTE["bg_card"],
            button_color=PALETTE["bg_soft"],
            button_hover_color=PALETTE["bg_card_hover"],
            command=self._on_theme_change,
        )
        self.theme_menu.set("Dark")
        self.theme_menu.grid(row=14, column=0, padx=12, pady=(0, 16), sticky="ew")

    def toggle_sidebar(self):
        self.sidebar_collapsed = not self.sidebar_collapsed
        collapsed = self.sidebar_collapsed

        target_w = (
            self.SIDEBAR_COLLAPSED_W if collapsed else self.SIDEBAR_EXPANDED_W
        )
        self.grid_columnconfigure(0, weight=0, minsize=target_w)
        self.sidebar.configure(width=target_w)

        if collapsed:
            self.btn_toggle_sidebar.configure(text="▶")
            self.lbl_brand_title.grid_remove()
            self.user_box.grid_remove()
            self.btn_commandes.configure(text="🛒", anchor="center")
            self.btn_agenda.configure(text="📅", anchor="center")
            self.btn_compta.configure(text="💶", anchor="center")
            self.btn_stocks.configure(text="📦", anchor="center")
            if self.is_admin:
                self.btn_admin.configure(text="🛡️", anchor="center")
                icons_extra = ["↻", "↓C", "↓A", "↓S"]
                for b, ic in zip(self.admin_extra_buttons, icons_extra):
                    b.configure(text=ic, anchor="center")
            self.btn_logout.configure(text="⏻", anchor="center")
            self.lbl_theme.grid_remove()
            self.theme_menu.grid_remove()
        else:
            self.btn_toggle_sidebar.configure(text="◀")
            self.lbl_brand_title.grid()
            self.user_box.grid()
            self.btn_commandes.configure(text="🛒  Prise de commande", anchor="w")
            self.btn_agenda.configure(text="📅  Agenda permanences", anchor="w")
            self.btn_compta.configure(text="💶  Comptabilité", anchor="w")
            self.btn_stocks.configure(text="📦  Gestion des stocks", anchor="w")
            if self.is_admin:
                self.btn_admin.configure(text="🛡️  Administration", anchor="w")
                labels_extra = [
                    "↻  Actualiser Supabase",
                    "↓  Export Compta CSV",
                    "↓  Export Agenda CSV",
                    "↓  Export Stocks CSV",
                ]
                for b, lb in zip(self.admin_extra_buttons, labels_extra):
                    b.configure(text=lb, anchor="w")
            self.btn_logout.configure(text="⏻  Déconnexion", anchor="w")
            self.lbl_theme.grid()
            self.theme_menu.grid()

        self.after(40, self.refresh_agenda_grid)

    def logout(self):
        self.logout_requested = True
        self.destroy()

    def _on_theme_change(self, mode: str):
        ctk.set_appearance_mode(mode)
        self.after(50, self.refresh_agenda_grid)

    def _build_main_container(self):
        self.main_container = ctk.CTkFrame(self, fg_color="transparent")
        self.main_container.grid(row=0, column=1, sticky="nsew", padx=16, pady=14)
        self.main_container.grid_columnconfigure(0, weight=1)
        self.main_container.grid_rowconfigure(0, weight=1)

        self.commandes_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.commandes_frame.grid_columnconfigure(0, weight=0, minsize=185)
        self.commandes_frame.grid_columnconfigure(1, weight=3)
        self.commandes_frame.grid_columnconfigure(2, weight=2, minsize=400)
        self.commandes_frame.grid_rowconfigure(1, weight=1)

        self.compta_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.compta_frame.grid_columnconfigure(0, weight=1)
        self.compta_frame.grid_rowconfigure(2, weight=1)

        self.agenda_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.agenda_frame.grid_columnconfigure(0, weight=2)
        self.agenda_frame.grid_columnconfigure(1, weight=1, minsize=410)
        self.agenda_frame.grid_rowconfigure(1, weight=1)

        # Vue Stocks avec barre de sous-onglets en ligne 0 et conteneur en ligne 1
        self.stocks_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.stocks_frame.grid_columnconfigure(0, weight=1)
        self.stocks_frame.grid_rowconfigure(1, weight=1)

        self.admin_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.admin_frame.grid_columnconfigure(0, weight=1)
        self.admin_frame.grid_rowconfigure(1, weight=1)

    def _reset_nav_buttons(self):
        active = PALETTE["accent"]
        idle = PALETTE["bg_card"]
        self.btn_commandes.configure(fg_color=idle, hover_color=PALETTE["bg_card_hover"])
        self.btn_agenda.configure(fg_color=idle, hover_color=PALETTE["bg_card_hover"])
        self.btn_compta.configure(fg_color=idle, hover_color=PALETTE["bg_card_hover"])
        self.btn_stocks.configure(fg_color=idle, hover_color=PALETTE["bg_card_hover"])
        if self.is_admin:
            self.btn_admin.configure(fg_color=idle, hover_color=PALETTE["bg_card_hover"])
        return active

    def show_view(self, view_name: str):
        self.commandes_frame.grid_forget()
        self.agenda_frame.grid_forget()
        self.compta_frame.grid_forget()
        self.stocks_frame.grid_forget()
        self.admin_frame.grid_forget()
        active = self._reset_nav_buttons()

        if view_name == "compta":
            self.compta_frame.grid(row=0, column=0, sticky="nsew")
            self.btn_compta.configure(fg_color=active, hover_color=PALETTE["accent_hover"])
            self.refresh_transactions()
        elif view_name == "stocks":
            self.stocks_frame.grid(row=0, column=0, sticky="nsew")
            self.btn_stocks.configure(fg_color=active, hover_color=PALETTE["accent_hover"])
            self.refresh_stocks()
            self._refresh_receipt_stock_choices()
        elif view_name == "agenda":
            self.agenda_frame.grid(row=0, column=0, sticky="nsew")
            self.btn_agenda.configure(fg_color=active, hover_color=PALETTE["accent_hover"])
            self.after(50, self.refresh_agenda_grid)
        elif view_name == "admin" and self.is_admin:
            self.admin_frame.grid(row=0, column=0, sticky="nsew")
            self.btn_admin.configure(fg_color=active, hover_color=PALETTE["accent_hover"])
            self.refresh_users()
        else:
            self.commandes_frame.grid(row=0, column=0, sticky="nsew")
            self.btn_commandes.configure(
                fg_color=active, hover_color=PALETTE["accent_hover"]
            )
            self.refresh_commandes_dashboard()

    # -------------------- VUE COMMANDES (DESIGN POS DYNAMIQUE) --------------------

    def _build_commandes_view(self):
        top_bar = ctk.CTkFrame(
            self.commandes_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        top_bar.grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 12))
        top_bar.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            top_bar,
            text="Prise de commande",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=PALETTE["text"],
        ).grid(row=0, column=0, padx=(16, 12), pady=10, sticky="w")

        self.cmd_search = ctk.CTkEntry(
            top_bar,
            placeholder_text="🔍  Rechercher un article (café, croissant, jus...)",
            height=38,
            corner_radius=10,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.cmd_search.grid(row=0, column=1, padx=8, pady=10, sticky="ew")
        self.cmd_search.bind("<KeyRelease>", lambda _e: self._render_catalog_tiles())

        self.cmd_avail_seg = ctk.CTkSegmentedButton(
            top_bar,
            values=["Tous", "Disponibles"],
            height=34,
            corner_radius=10,
            selected_color=PALETTE["accent"],
            selected_hover_color=PALETTE["accent_hover"],
            unselected_color=PALETTE["bg_soft"],
            unselected_hover_color=PALETTE["bg_card_hover"],
            command=self._on_cmd_avail_change,
        )
        self.cmd_avail_seg.set("Tous")
        self.cmd_avail_seg.grid(row=0, column=2, padx=(8, 16), pady=10)

        cat_panel = ctk.CTkFrame(
            self.commandes_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        cat_panel.grid(row=1, column=0, sticky="nsew", padx=(0, 10))
        cat_panel.grid_columnconfigure(0, weight=1)
        cat_panel.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            cat_panel,
            text="Catégories",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=PALETTE["text"],
        ).grid(row=0, column=0, padx=12, pady=(12, 6), sticky="w")

        self.cmd_cat_scroll = ctk.CTkScrollableFrame(
            cat_panel, fg_color="transparent"
        )
        self.cmd_cat_scroll.grid(row=1, column=0, sticky="nsew", padx=6, pady=(0, 8))
        self.cmd_cat_scroll.grid_columnconfigure(0, weight=1)

        catalog_panel = ctk.CTkFrame(
            self.commandes_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        catalog_panel.grid(row=1, column=1, sticky="nsew", padx=(0, 10))
        catalog_panel.grid_columnconfigure(0, weight=1)
        catalog_panel.grid_rowconfigure(1, weight=1)

        hint_bar = ctk.CTkFrame(catalog_panel, fg_color="transparent")
        hint_bar.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 4))
        hint_bar.grid_columnconfigure(0, weight=1)

        self.lbl_catalog_count = ctk.CTkLabel(
            hint_bar,
            text="0 article",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=PALETTE["text"],
        )
        self.lbl_catalog_count.grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            hint_bar,
            text="Photos dans photos_stocks/ ou via 📷",
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
        ).grid(row=0, column=1, sticky="e")

        self.cmd_tiles_scroll = ctk.CTkScrollableFrame(
            catalog_panel, fg_color="transparent"
        )
        self.cmd_tiles_scroll.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self.cmd_tiles_scroll.grid_columnconfigure((0, 1, 2), weight=1, uniform="tile")

        right_panel = ctk.CTkFrame(
            self.commandes_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        right_panel.grid(row=1, column=2, sticky="nsew")
        right_panel.grid_columnconfigure(0, weight=1)
        right_panel.grid_rowconfigure(4, weight=1)
        right_panel.grid_rowconfigure(8, weight=1)

        ticket_header = ctk.CTkFrame(right_panel, fg_color="transparent")
        ticket_header.grid(row=0, column=0, padx=14, pady=(12, 4), sticky="ew")
        ticket_header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            ticket_header,
            text="Ticket en cours",
            font=ctk.CTkFont(size=17, weight="bold"),
            text_color=PALETTE["text"],
        ).grid(row=0, column=0, sticky="w")

        self.lbl_cart_badge = ctk.CTkLabel(
            ticket_header,
            text="0 article",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#60A5FA",
        )
        self.lbl_cart_badge.grid(row=0, column=1, sticky="e")

        quick_tables = ctk.CTkFrame(right_panel, fg_color="transparent")
        quick_tables.grid(row=1, column=0, padx=12, pady=(2, 6), sticky="ew")
        for idx, preset in enumerate(["Comptoir", "Table 1", "Table 2", "À emporter"]):
            ctk.CTkButton(
                quick_tables,
                text=preset,
                height=28,
                corner_radius=8,
                fg_color=PALETTE["bg_soft"],
                hover_color=PALETTE["bg_card_hover"],
                text_color=PALETTE["text"],
                font=ctk.CTkFont(size=11, weight="bold"),
                command=lambda p=preset: self._set_client_preset(p),
            ).grid(row=0, column=idx, padx=2, sticky="ew")
            quick_tables.grid_columnconfigure(idx, weight=1)

        client_row = ctk.CTkFrame(right_panel, fg_color="transparent")
        client_row.grid(row=2, column=0, padx=12, pady=(0, 6), sticky="ew")
        client_row.grid_columnconfigure(0, weight=1)

        self.cmd_client = ctk.CTkEntry(
            client_row,
            placeholder_text="Nom de table ou client",
            height=34,
            corner_radius=9,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.cmd_client.insert(0, "Comptoir")
        self.cmd_client.grid(row=0, column=0, padx=(0, 8), sticky="ew")

        self.cmd_record_compta = ctk.CTkCheckBox(
            client_row,
            text="Compta",
            checkbox_width=18,
            checkbox_height=18,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
        )
        self.cmd_record_compta.select()
        self.cmd_record_compta.grid(row=0, column=1)

        ctk.CTkLabel(
            right_panel,
            text="Détails de la commande",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=PALETTE["text_muted"],
        ).grid(row=3, column=0, padx=14, pady=(2, 2), sticky="w")

        self.cmd_cart_scroll = ctk.CTkScrollableFrame(
            right_panel,
            height=210,
            fg_color=PALETTE["bg_input"],
            corner_radius=10,
        )
        self.cmd_cart_scroll.grid(row=4, column=0, padx=12, pady=4, sticky="nsew")
        self.cmd_cart_scroll.grid_columnconfigure(0, weight=1)

        total_bar = ctk.CTkFrame(
            right_panel,
            fg_color=PALETTE["bg_soft"],
            corner_radius=12,
            border_width=1,
            border_color=PALETTE["border"],
        )
        total_bar.grid(row=5, column=0, padx=12, pady=6, sticky="ew")
        total_bar.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            total_bar,
            text="Don minimum ",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=PALETTE["text_muted"],
        ).grid(row=0, column=0, padx=14, pady=10, sticky="w")

        self.lbl_cmd_total = ctk.CTkLabel(
            total_bar,
            text="0,00 €",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color=PALETTE["text"],
        )
        self.lbl_cmd_total.grid(row=0, column=1, padx=14, pady=10, sticky="e")

        btn_row = ctk.CTkFrame(right_panel, fg_color="transparent")
        btn_row.grid(row=6, column=0, padx=12, pady=(0, 8), sticky="ew")
        btn_row.grid_columnconfigure(1, weight=1)

        ctk.CTkButton(
            btn_row,
            text="Vider",
            width=78,
            height=40,
            corner_radius=10,
            fg_color=PALETTE["bg_soft"],
            hover_color=PALETTE["bg_card_hover"],
            text_color=PALETTE["text"],
            command=self._clear_cart,
        ).grid(row=0, column=0, padx=(0, 6))

        ctk.CTkButton(
            btn_row,
            text="Encaisser & Déduire  →",
            height=40,
            corner_radius=10,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=self.submit_order,
        ).grid(row=0, column=1, sticky="ew")

        ctk.CTkLabel(
            right_panel,
            text="Commandes récentes",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=PALETTE["text_muted"],
        ).grid(row=7, column=0, padx=14, pady=(2, 2), sticky="w")

        self.cmd_history_scroll = ctk.CTkScrollableFrame(
            right_panel,
            height=130,
            fg_color=PALETTE["bg_input"],
            corner_radius=10,
        )
        self.cmd_history_scroll.grid(
            row=8, column=0, padx=12, pady=(0, 12), sticky="nsew"
        )
        self.cmd_history_scroll.grid_columnconfigure(0, weight=1)

    def _set_client_preset(self, label: str):
        self.cmd_client.delete(0, "end")
        self.cmd_client.insert(0, label)

    def _on_cmd_avail_change(self, val: str):
        self.only_in_stock_cmd = val == "Disponibles"
        self._render_catalog_tiles()

    def _select_cmd_category(self, category: str):
        self.selected_cmd_category = category
        self._render_category_pills()
        self._render_catalog_tiles()

    def _render_category_pills(self):
        for w in self.cmd_cat_scroll.winfo_children():
            w.destroy()
        self.category_buttons.clear()

        cat_list = ["Toutes"] + self.CATEGORIES_STOCKS
        for cat in cat_list:
            if cat == "Toutes":
                count = len(self.stock_cache)
                label_txt = "Tous les articles"
            else:
                count = sum(1 for s in self.stock_cache if s.get("categorie") == cat)
                label_txt = cat

            is_active = self.selected_cmd_category == cat
            pill = ctk.CTkFrame(
                self.cmd_cat_scroll,
                corner_radius=10,
                fg_color=PALETTE["accent"] if is_active else PALETTE["bg_soft"],
                border_width=1,
                border_color=PALETTE["accent"] if is_active else PALETTE["border"],
            )
            pill.pack(fill="x", pady=3, padx=2)
            pill.grid_columnconfigure(0, weight=1)

            lbl_name = ctk.CTkLabel(
                pill,
                text=label_txt,
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color="#FFFFFF" if is_active else PALETTE["text"],
                anchor="w",
                wraplength=145,
                justify="left",
            )
            lbl_name.grid(row=0, column=0, padx=10, pady=(7, 0), sticky="w")

            lbl_cnt = ctk.CTkLabel(
                pill,
                text=f"{count} article(s)",
                font=ctk.CTkFont(size=10),
                text_color="#DBEAFE" if is_active else PALETTE["text_muted"],
                anchor="w",
            )
            lbl_cnt.grid(row=1, column=0, padx=10, pady=(0, 7), sticky="w")

            for widget in (pill, lbl_name, lbl_cnt):
                widget.bind(
                    "<Button-1>",
                    lambda _e, c_name=cat: self._select_cmd_category(c_name),
                )

    def refresh_commandes_dashboard(self):
        try:
            self.stock_cache = self.db.get_stocks("Toutes")
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        valid_ids = {int(s["id"]): s for s in self.stock_cache}
        to_remove = []
        for sid, line in self.cart.items():
            if sid not in valid_ids:
                to_remove.append(sid)
            else:
                avail = float(valid_ids[sid]["quantite"])
                line["current_stock"] = avail
                if line["qty"] > avail:
                    line["qty"] = avail
                if line["qty"] <= 0:
                    to_remove.append(sid)
        for sid in to_remove:
            del self.cart[sid]

        self._render_category_pills()
        self._render_catalog_tiles()
        self._render_cart()
        self._render_recent_orders()

    def _render_catalog_tiles(self):
        for w in self.cmd_tiles_scroll.winfo_children():
            w.destroy()

        query = self.cmd_search.get().strip().lower()
        cat_filter = self.selected_cmd_category

        items = []
        for s in self.stock_cache:
            qty = float(s.get("quantite", 0))
            if self.only_in_stock_cmd and qty <= 0:
                continue
            if cat_filter != "Toutes" and s.get("categorie") != cat_filter:
                continue
            if query and query not in str(s.get("nom", "")).lower():
                continue
            items.append(s)

        self.lbl_catalog_count.configure(
            text=f"{len(items)} article{'s' if len(items) > 1 else ''}"
        )

        if not items:
            ctk.CTkLabel(
                self.cmd_tiles_scroll,
                text="Aucun article trouvé. Ajoutez des produits dans « Gestion des stocks ».",
                text_color=PALETTE["text_muted"],
            ).grid(row=0, column=0, columnspan=3, pady=32)
            return

        cols = 3
        for idx, s in enumerate(items):
            r = idx // cols
            c = idx % cols
            sid = int(s["id"])
            qty = float(s.get("quantite", 0))
            seuil = float(s.get("seuil_alerte", 0))
            available = qty > 0
            in_cart_qty = self.cart[sid]["qty"] if sid in self.cart else 0.0

            if qty <= 0:
                badge_bg = "#450A0A"
                badge_fg = "#FCA5A5"
                status_txt = "Rupture"
            elif qty <= seuil:
                badge_bg = "#451A03"
                badge_fg = "#FCD34D"
                status_txt = f"★ Bas • {self._format_qty(qty)} {s['unite']}"
            else:
                badge_bg = "#052E16"
                badge_fg = "#86EFAC"
                status_txt = f"{self._format_qty(qty)} {s['unite']} dispo"

            tile = ctk.CTkFrame(
                self.cmd_tiles_scroll,
                corner_radius=14,
                fg_color=PALETTE["bg_soft"],
                border_width=1,
                border_color=PALETTE["accent"] if in_cart_qty > 0 else PALETTE["border"],
            )
            tile.grid(row=r, column=c, padx=6, pady=6, sticky="nsew")
            tile.grid_columnconfigure(0, weight=1)

            top_badge_row = ctk.CTkFrame(tile, fg_color="transparent")
            top_badge_row.grid(row=0, column=0, padx=10, pady=(8, 2), sticky="ew")
            top_badge_row.grid_columnconfigure(0, weight=1)

            badge = ctk.CTkFrame(top_badge_row, fg_color=badge_bg, corner_radius=7)
            badge.grid(row=0, column=0, sticky="w")
            ctk.CTkLabel(
                badge,
                text=status_txt,
                font=ctk.CTkFont(size=10, weight="bold"),
                text_color=badge_fg,
            ).pack(padx=7, pady=2)

            ctk.CTkButton(
                top_badge_row,
                text="📷",
                width=26,
                height=22,
                corner_radius=6,
                fg_color="transparent",
                hover_color=PALETTE["bg_card_hover"],
                text_color=PALETTE["text_muted"],
                command=lambda item=s: self._attach_photo_to_stock(item),
            ).grid(row=0, column=1, sticky="e")

            resolved_img = self._resolve_product_photo(s, max_w=122, max_h=82)
            if resolved_img is not None:
                lbl_img = ctk.CTkLabel(
                    tile,
                    text="",
                    image=resolved_img,
                    fg_color="transparent",
                )
                lbl_img.grid(row=1, column=0, padx=8, pady=(4, 4))
                if available:
                    lbl_img.bind(
                        "<Button-1>", lambda _e, item=s: self._add_to_cart(item)
                    )
            else:
                initiales = "".join(
                    mot[0].upper() for mot in str(s.get("nom", "?")).split()[:2]
                )
                lbl_ph = ctk.CTkLabel(
                    tile,
                    text=initiales or "?",
                    font=ctk.CTkFont(size=22, weight="bold"),
                    text_color="#93C5FD",
                    fg_color="transparent",
                    height=64,
                )
                lbl_ph.grid(row=1, column=0, padx=8, pady=(4, 4))
                if available:
                    lbl_ph.bind(
                        "<Button-1>", lambda _e, item=s: self._add_to_cart(item)
                    )

            ctk.CTkLabel(
                tile,
                text=s["nom"],
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=PALETTE["text"],
                wraplength=175,
                justify="center",
            ).grid(row=2, column=0, padx=10, pady=(0, 1))

            ctk.CTkLabel(
                tile,
                text=s.get("categorie", ""),
                font=ctk.CTkFont(size=10),
                text_color=PALETTE["text_muted"],
                justify="center",
            ).grid(row=3, column=0, padx=10, pady=(0, 6))

            stepper = ctk.CTkFrame(tile, fg_color="transparent")
            stepper.grid(row=4, column=0, padx=10, pady=(0, 10), sticky="ew")
            stepper.grid_columnconfigure(1, weight=1)

            ctk.CTkButton(
                stepper,
                text="−",
                width=32,
                height=30,
                corner_radius=8,
                fg_color=PALETTE["bg_card"],
                hover_color=PALETTE["bg_card_hover"],
                text_color=PALETTE["text"],
                font=ctk.CTkFont(size=14, weight="bold"),
                state="normal" if in_cart_qty > 0 else "disabled",
                command=lambda item_id=sid: self._change_cart_qty(item_id, -1.0),
            ).grid(row=0, column=0)

            ctk.CTkLabel(
                stepper,
                text=self._format_qty(in_cart_qty),
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color="#60A5FA" if in_cart_qty > 0 else PALETTE["text_muted"],
            ).grid(row=0, column=1)

            ctk.CTkButton(
                stepper,
                text="+",
                width=32,
                height=30,
                corner_radius=8,
                fg_color=PALETTE["accent"] if available else PALETTE["bg_card"],
                hover_color=PALETTE["accent_hover"],
                text_color="#FFFFFF",
                font=ctk.CTkFont(size=14, weight="bold"),
                state="normal" if available else "disabled",
                command=lambda item=s: self._add_to_cart(item),
            ).grid(row=0, column=2)

    def _add_to_cart(self, stock_item: dict):
        sid = int(stock_item["id"])
        avail = float(stock_item.get("quantite", 0))
        if avail <= 0:
            messagebox.showwarning(
                "Stock épuisé", f"{stock_item['nom']} est en rupture."
            )
            return

        current_in_cart = self.cart[sid]["qty"] if sid in self.cart else 0.0
        if current_in_cart + 1.0 > avail:
            messagebox.showwarning(
                "Stock insuffisant",
                f"Stock max disponible pour {stock_item['nom']} : {self._format_qty(avail)} {stock_item['unite']}.",
            )
            return

        if sid in self.cart:
            self.cart[sid]["qty"] = round(self.cart[sid]["qty"] + 1.0, 2)
        else:
            self.cart[sid] = {
                "stock_id": sid,
                "nom": stock_item["nom"],
                "qty": 1.0,
                "unite": stock_item.get("unite") or "unité(s)",
                "current_stock": avail,
                "prix_unitaire": 0.0,
            }
        self._render_cart()
        self._render_catalog_tiles()

    def _change_cart_qty(self, sid: int, delta: float):
        if sid not in self.cart:
            return
        line = self.cart[sid]
        new_qty = round(line["qty"] + delta, 2)
        if new_qty <= 0:
            del self.cart[sid]
        elif new_qty > line["current_stock"]:
            messagebox.showwarning(
                "Stock insuffisant",
                f"Maximum disponible : {self._format_qty(line['current_stock'])} {line['unite']}.",
            )
            return
        else:
            line["qty"] = new_qty
        self._render_cart()
        self._render_catalog_tiles()

    def _update_cart_price(self, sid: int, raw_val: str):
        if sid not in self.cart:
            return
        try:
            prix = self._parse_optional_amount(raw_val, "le prix unitaire")
            self.cart[sid]["prix_unitaire"] = prix if prix is not None else 0.0
        except ValueError:
            self.cart[sid]["prix_unitaire"] = 0.0
        self._refresh_cart_total_label()

    def _refresh_cart_total_label(self):
        total = sum(
            float(l["qty"]) * float(l["prix_unitaire"]) for l in self.cart.values()
        )
        nb_articles = sum(float(l["qty"]) for l in self.cart.values())
        self.lbl_cmd_total.configure(text=f"{total:,.2f} €".replace(",", " "))
        txt_nb = (
            "1 article"
            if nb_articles == 1
            else f"{self._format_qty(nb_articles)} articles"
        )
        self.lbl_cart_badge.configure(text=txt_nb)

    def _clear_cart(self):
        self.cart.clear()
        self._render_cart()
        self._render_catalog_tiles()

    def _render_cart(self):
        for w in self.cmd_cart_scroll.winfo_children():
            w.destroy()

        if not self.cart:
            ctk.CTkLabel(
                self.cmd_cart_scroll,
                text="Cliquez sur « + » sur une carte pour ajouter des articles au ticket.",
                text_color=PALETTE["text_muted"],
                wraplength=320,
            ).pack(pady=28)
            self._refresh_cart_total_label()
            return

        for sid, line in self.cart.items():
            row = ctk.CTkFrame(
                self.cmd_cart_scroll,
                fg_color=PALETTE["bg_card"],
                corner_radius=9,
            )
            row.pack(fill="x", pady=3, padx=3)
            row.grid_columnconfigure(0, weight=1)

            ctk.CTkLabel(
                row,
                text=f"{line['nom']}",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=PALETTE["text"],
                anchor="w",
            ).grid(row=0, column=0, padx=(8, 4), pady=6, sticky="ew")

            ctk.CTkButton(
                row,
                text="-",
                width=24,
                height=24,
                corner_radius=6,
                fg_color=PALETTE["bg_soft"],
                hover_color=PALETTE["bg_card_hover"],
                command=lambda item_id=sid: self._change_cart_qty(item_id, -1.0),
            ).grid(row=0, column=1, padx=1, pady=6)

            ctk.CTkLabel(
                row,
                text=f"×{self._format_qty(line['qty'])}",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color="#60A5FA",
                width=32,
            ).grid(row=0, column=2, padx=2, pady=6)

            ctk.CTkButton(
                row,
                text="+",
                width=24,
                height=24,
                corner_radius=6,
                fg_color=PALETTE["accent"],
                hover_color=PALETTE["accent_hover"],
                command=lambda item_id=sid: self._change_cart_qty(item_id, 1.0),
            ).grid(row=0, column=3, padx=1, pady=6)

            e_prix = ctk.CTkEntry(
                row,
                width=64,
                height=24,
                corner_radius=6,
                placeholder_text="Prix €",
                fg_color=PALETTE["bg_input"],
                border_color=PALETTE["border"],
            )
            e_prix.insert(
                0, f"{line['prix_unitaire']:.2f}" if line["prix_unitaire"] else ""
            )
            e_prix.grid(row=0, column=4, padx=(4, 8), pady=6)
            e_prix.bind(
                "<KeyRelease>",
                lambda _e, item_id=sid, widget=e_prix: self._update_cart_price(
                    item_id, widget.get()
                ),
            )

        self._refresh_cart_total_label()

    def submit_order(self):
        if not self.cart:
            messagebox.showwarning(
                "Panier vide", "Ajoutez au moins un article à la commande."
            )
            return

        total = 0.0
        for line in self.cart.values():
            if line["qty"] <= 0 or line["qty"] > line["current_stock"]:
                messagebox.showerror(
                    "Quantité invalide",
                    f"Quantité hors stock pour {line['nom']}.",
                )
                return
            total += float(line["qty"]) * float(line["prix_unitaire"])

        client_label = self.cmd_client.get().strip() or "Comptoir"
        record_compta = self.cmd_record_compta.get() == 1

        try:
            self.db.create_order_and_deduct_stock(
                client_label=client_label,
                cart_lines=list(self.cart.values()),
                total=total,
                created_by=self.current_user["username"],
                record_compta=record_compta,
            )
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        self.cart.clear()
        self.refresh_commandes_dashboard()
        messagebox.showinfo(
            "Commande enregistrée",
            f"Ticket '{client_label}' validé et stocks mis à jour.",
        )

    def _render_recent_orders(self):
        for w in self.cmd_history_scroll.winfo_children():
            w.destroy()

        try:
            orders = self.db.get_recent_orders(limit=15)
        except SupabaseError:
            orders = []

        if not orders:
            ctk.CTkLabel(
                self.cmd_history_scroll,
                text="Aucune commande enregistrée.",
                text_color=PALETTE["text_muted"],
            ).pack(pady=12)
            return

        for o in orders:
            raw_items = o.get("items") or []
            if isinstance(raw_items, str):
                try:
                    raw_items = json.loads(raw_items)
                except ValueError:
                    raw_items = []
            resume = ", ".join(
                f"{self._format_qty(float(it.get('qty', 0)))}× {it.get('nom', '')}"
                for it in raw_items
            )
            tot_val = float(o.get("total", 0))
            horodatage = str(o.get("created_at", ""))[:16].replace("T", " ")

            card = ctk.CTkFrame(
                self.cmd_history_scroll,
                fg_color=PALETTE["bg_card"],
                corner_radius=8,
            )
            card.pack(fill="x", pady=2, padx=3)
            card.grid_columnconfigure(0, weight=1)

            ctk.CTkLabel(
                card,
                text=f"{o.get('client_label', 'Comptoir')} • {horodatage}",
                font=ctk.CTkFont(size=11, weight="bold"),
                text_color=PALETTE["text"],
                anchor="w",
            ).grid(row=0, column=0, padx=8, pady=(4, 0), sticky="w")

            ctk.CTkLabel(
                card,
                text=f"{tot_val:,.2f} €".replace(",", " "),
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=PALETTE["success"],
            ).grid(row=0, column=1, padx=8, pady=(4, 0), sticky="e")

            if resume:
                ctk.CTkLabel(
                    card,
                    text=resume,
                    font=ctk.CTkFont(size=11),
                    text_color=PALETTE["text_muted"],
                    wraplength=320,
                    justify="left",
                    anchor="w",
                ).grid(row=1, column=0, columnspan=2, padx=8, pady=(0, 4), sticky="w")

    # -------------------- VUE GESTION DES STOCKS + SOUS-ONGLETS --------------------

    def _build_stocks_view(self):
        subtab_bar = ctk.CTkFrame(
            self.stocks_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        subtab_bar.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        subtab_bar.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            subtab_bar,
            text="📦 Gestion des stocks",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=PALETTE["text"],
        ).grid(row=0, column=0, padx=(16, 12), pady=10, sticky="w")

        self.stocks_subtab_seg = ctk.CTkSegmentedButton(
            subtab_bar,
            values=["Inventaire & produits", "Import tickets de caisse"],
            height=36,
            corner_radius=10,
            font=ctk.CTkFont(size=12, weight="bold"),
            selected_color=PALETTE["accent"],
            selected_hover_color=PALETTE["accent_hover"],
            unselected_color=PALETTE["bg_soft"],
            unselected_hover_color=PALETTE["bg_card_hover"],
            command=self._on_stocks_subtab_change,
        )
        self.stocks_subtab_seg.set("Inventaire & produits")
        self.stocks_subtab_seg.grid(row=0, column=1, padx=(8, 16), pady=10, sticky="e")

        self.stocks_body_container = ctk.CTkFrame(
            self.stocks_frame, fg_color="transparent"
        )
        self.stocks_body_container.grid(row=1, column=0, sticky="nsew")
        self.stocks_body_container.grid_columnconfigure(0, weight=1)
        self.stocks_body_container.grid_rowconfigure(0, weight=1)

        self.stocks_inventory_tab = ctk.CTkFrame(
            self.stocks_body_container, fg_color="transparent"
        )
        self.stocks_inventory_tab.grid_columnconfigure(0, weight=1)
        self.stocks_inventory_tab.grid_rowconfigure(2, weight=1)

        self.stocks_receipts_tab = ctk.CTkFrame(
            self.stocks_body_container, fg_color="transparent"
        )
        self.stocks_receipts_tab.grid_columnconfigure(0, weight=1)
        self.stocks_receipts_tab.grid_rowconfigure(2, weight=1)

        self._build_stocks_inventory_subtab()
        self._build_stocks_receipts_subtab()
        self._show_stocks_subtab("Inventaire & produits")

    def _on_stocks_subtab_change(self, tab_name: str):
        self._show_stocks_subtab(tab_name)

    def _show_stocks_subtab(self, tab_name: str):
        self.stocks_inventory_tab.grid_forget()
        self.stocks_receipts_tab.grid_forget()
        if tab_name == "Import tickets de caisse":
            self.stocks_receipts_tab.grid(row=0, column=0, sticky="nsew")
            self._refresh_receipt_stock_choices()
            self._render_receipt_lines()
        else:
            self.stocks_inventory_tab.grid(row=0, column=0, sticky="nsew")
            self.refresh_stocks()

    def _build_stocks_inventory_subtab(self):
        kpi_row = ctk.CTkFrame(self.stocks_inventory_tab, fg_color="transparent")
        kpi_row.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        kpi_row.grid_columnconfigure((0, 1, 2), weight=1, uniform="stock_kpi")

        _, self.lbl_stock_total = self._create_kpi_card(
            kpi_row, 0, "Articles suivis", "0", "#60A5FA"
        )
        _, self.lbl_stock_alerte = self._create_kpi_card(
            kpi_row, 1, "Alertes stock bas", "0", PALETTE["warning"]
        )
        _, self.lbl_stock_rupture = self._create_kpi_card(
            kpi_row, 2, "En rupture (0)", "0", PALETTE["danger"]
        )

        form_card = ctk.CTkFrame(
            self.stocks_inventory_tab,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        form_card.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        form_card.grid_columnconfigure((0, 1, 2, 3, 4), weight=1)

        ctk.CTkLabel(
            form_card,
            text="Ajouter un produit en stock",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, columnspan=5, padx=14, pady=(10, 6), sticky="w")

        self.st_nom = ctk.CTkEntry(
            form_card,
            placeholder_text="Produit (ex. Café grains 1kg, Lait entier)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.st_nom.grid(row=1, column=0, padx=(14, 6), pady=8, sticky="ew")

        self.st_categorie = ctk.CTkComboBox(
            form_card,
            values=self.CATEGORIES_STOCKS,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.st_categorie.set(self.CATEGORIES_STOCKS[0])
        self.st_categorie.grid(row=1, column=1, padx=6, pady=8, sticky="ew")

        self.st_quantite = ctk.CTkEntry(
            form_card,
            placeholder_text="Quantité initiale (ex. 12)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.st_quantite.grid(row=1, column=2, padx=6, pady=8, sticky="ew")

        self.st_unite = ctk.CTkEntry(
            form_card,
            placeholder_text="Unité (paquets, L, boîtes...)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.st_unite.insert(0, "unité(s)")
        self.st_unite.grid(row=1, column=3, padx=6, pady=8, sticky="ew")

        self.st_seuil = ctk.CTkEntry(
            form_card,
            placeholder_text="Seuil d'alerte (ex. 3)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.st_seuil.insert(0, "3")
        self.st_seuil.grid(row=1, column=4, padx=(6, 14), pady=8, sticky="ew")

        ctk.CTkButton(
            form_card,
            text="+ Ajouter au stock",
            corner_radius=9,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=self.add_stock_item,
        ).grid(row=2, column=4, padx=(6, 14), pady=(0, 12), sticky="e")

        list_card = ctk.CTkFrame(
            self.stocks_inventory_tab,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        list_card.grid(row=2, column=0, sticky="nsew")
        list_card.grid_columnconfigure(0, weight=1)
        list_card.grid_rowconfigure(1, weight=1)

        header_row = ctk.CTkFrame(list_card, fg_color="transparent")
        header_row.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 6))
        header_row.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header_row,
            text="État des stocks (ajustement rapide en fin de permanence)",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, sticky="w")

        self.st_only_alert = ctk.CTkCheckBox(
            header_row,
            text="Alertes uniquement",
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=self.refresh_stocks,
        )
        self.st_only_alert.grid(row=0, column=1, padx=10)

        self.st_filter_cat = ctk.CTkOptionMenu(
            header_row,
            values=["Toutes"] + self.CATEGORIES_STOCKS,
            width=190,
            fg_color=PALETTE["bg_soft"],
            button_color=PALETTE["bg_card_hover"],
            command=lambda _: self.refresh_stocks(),
        )
        self.st_filter_cat.set("Toutes")
        self.st_filter_cat.grid(row=0, column=2, sticky="e")

        self.st_scroll = ctk.CTkScrollableFrame(list_card, fg_color="transparent")
        self.st_scroll.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        self.st_scroll.grid_columnconfigure(0, weight=1)

    # -------------------- SOUS-ONGLET IMPORT TICKETS DE CAISSE --------------------

    def _build_stocks_receipts_subtab(self):
        meta_card = ctk.CTkFrame(
            self.stocks_receipts_tab,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        meta_card.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        meta_card.grid_columnconfigure((0, 1, 2, 3), weight=1)

        ctk.CTkLabel(
            meta_card,
            text="Importer un ticket de caisse fournisseur",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, columnspan=4, padx=14, pady=(10, 4), sticky="w")

        today_str = datetime.now().strftime("%Y-%m-%d")

        self.rc_date = ctk.CTkEntry(
            meta_card,
            placeholder_text="Date ticket (AAAA-MM-JJ)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.rc_date.insert(0, today_str)
        self.rc_date.grid(row=1, column=0, padx=(14, 6), pady=6, sticky="ew")

        self.rc_fournisseur = ctk.CTkEntry(
            meta_card,
            placeholder_text="Enseigne / Fournisseur (ex. Metro, Carrefour)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.rc_fournisseur.grid(row=1, column=1, padx=6, pady=6, sticky="ew")

        self.rc_total = ctk.CTkEntry(
            meta_card,
            placeholder_text="Total ticket (€, auto si vide)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.rc_total.grid(row=1, column=2, padx=6, pady=6, sticky="ew")

        self.rc_default_cat = ctk.CTkComboBox(
            meta_card,
            values=self.CATEGORIES_STOCKS,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.rc_default_cat.set(self.CATEGORIES_STOCKS[0])
        self.rc_default_cat.grid(row=1, column=3, padx=(6, 14), pady=6, sticky="ew")

        actions_row = ctk.CTkFrame(meta_card, fg_color="transparent")
        actions_row.grid(
            row=2, column=0, columnspan=4, padx=14, pady=(2, 10), sticky="ew"
        )
        actions_row.grid_columnconfigure(3, weight=1)

        ctk.CTkButton(
            actions_row,
            text="📂 Importer fichier (CSV / TXT / JSON / Image / PDF)",
            height=34,
            corner_radius=9,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self.import_receipt_file,
        ).grid(row=0, column=0, padx=(0, 8))

        ctk.CTkButton(
            actions_row,
            text="📝 Coller / Analyser texte ticket",
            height=34,
            corner_radius=9,
            fg_color=PALETTE["bg_soft"],
            hover_color=PALETTE["bg_card_hover"],
            border_width=1,
            border_color=PALETTE["border"],
            command=self._open_paste_receipt_dialog,
        ).grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            actions_row,
            text="+ Ajouter une ligne",
            height=34,
            corner_radius=9,
            fg_color=PALETTE["bg_soft"],
            hover_color=PALETTE["bg_card_hover"],
            border_width=1,
            border_color=PALETTE["border"],
            command=self._add_empty_receipt_line,
        ).grid(row=0, column=2, padx=(0, 8))

        self.lbl_receipt_source = ctk.CTkLabel(
            actions_row,
            text="Aucun fichier importé",
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
            anchor="e",
        )
        self.lbl_receipt_source.grid(row=0, column=3, sticky="e")

        lines_card = ctk.CTkFrame(
            self.stocks_receipts_tab,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        lines_card.grid(row=1, column=0, rowspan=2, sticky="nsew", pady=(0, 10))
        lines_card.grid_columnconfigure(0, weight=1)
        lines_card.grid_rowconfigure(1, weight=1)

        hdr = ctk.CTkFrame(lines_card, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 4))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Lignes du ticket à intégrer au stock",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=0, column=0, sticky="w")

        self.lbl_receipt_summary = ctk.CTkLabel(
            hdr,
            text="0 ligne • Total calculé : 0,00 €",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#60A5FA",
        ).grid(row=0, column=1, sticky="e")

        self.rc_lines_scroll = ctk.CTkScrollableFrame(
            lines_card, fg_color="transparent"
        )
        self.rc_lines_scroll.grid(
            row=1, column=0, sticky="nsew", padx=10, pady=(4, 8)
        )
        self.rc_lines_scroll.grid_columnconfigure(0, weight=1)

        footer_bar = ctk.CTkFrame(
            lines_card,
            fg_color=PALETTE["bg_soft"],
            corner_radius=10,
            border_width=1,
            border_color=PALETTE["border"],
        )
        footer_bar.grid(row=2, column=0, padx=12, pady=(0, 12), sticky="ew")
        footer_bar.grid_columnconfigure(2, weight=1)

        self.rc_record_depense = ctk.CTkCheckBox(
            footer_bar,
            text="Enregistrer la dépense en comptabilité",
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
        )
        self.rc_record_depense.select()
        self.rc_record_depense.grid(row=0, column=0, padx=(12, 8), pady=10, sticky="w")

        self.rc_depense_cat = ctk.CTkComboBox(
            footer_bar,
            values=self.CATEGORIES_DEPENSES,
            width=250,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.rc_depense_cat.set(self.CATEGORIES_DEPENSES[0])
        self.rc_depense_cat.grid(row=0, column=1, padx=6, pady=10, sticky="w")

        ctk.CTkButton(
            footer_bar,
            text="Effacer",
            width=84,
            height=36,
            corner_radius=9,
            fg_color=PALETTE["bg_card"],
            hover_color=PALETTE["bg_card_hover"],
            command=self._clear_receipt_lines,
        ).grid(row=0, column=3, padx=(6, 6), pady=10)

        ctk.CTkButton(
            footer_bar,
            text="Valider & Mettre à jour les stocks  →",
            height=36,
            corner_radius=9,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=PALETTE["success"],
            hover_color="#16A34A",
            text_color="#052E16",
            command=self.apply_receipt_to_stock,
        ).grid(row=0, column=4, padx=(0, 12), pady=10)

    def _refresh_receipt_stock_choices(self):
        if not self.stock_cache:
            try:
                self.stock_cache = self.db.get_stocks("Toutes")
            except SupabaseError:
                self.stock_cache = []
        for line in self.receipt_lines:
            if not line.get("stock_id"):
                matched = self._find_best_stock_match(line.get("nom", ""))
                if matched:
                    line["stock_id"] = int(matched["id"])

    def _find_best_stock_match(self, raw_name: str) -> dict | None:
        needle = _normalize_match(raw_name)
        if not needle:
            return None
        for s in self.stock_cache:
            if _normalize_match(str(s.get("nom", ""))) == needle:
                return s
        for s in self.stock_cache:
            cand = _normalize_match(str(s.get("nom", "")))
            if cand and (cand in needle or needle in cand):
                return s
        return None

    def _add_empty_receipt_line(self):
        matched = self._find_best_stock_match("")
        self.receipt_lines.append(
            {
                "nom": "",
                "qty": 1.0,
                "prix_unitaire": 0.0,
                "stock_id": int(matched["id"]) if matched else None,
            }
        )
        self._render_receipt_lines()

    def _clear_receipt_lines(self):
        self.receipt_lines.clear()
        self.receipt_source_file = ""
        self.lbl_receipt_source.configure(text="Aucun fichier importé")
        self.rc_total.delete(0, "end")
        self._render_receipt_lines()

    def _parse_number_fr(self, raw: str) -> float | None:
        cleaned = (
            str(raw)
            .replace("€", "")
            .replace("\u00a0", "")
            .replace("\u202f", "")
            .replace(" ", "")
            .replace(",", ".")
            .strip()
        )
        if not cleaned:
            return None
        try:
            return float(cleaned)
        except ValueError:
            return None

    def _parse_receipt_lines_from_text(self, text: str) -> list[dict]:
        """Extrait des lignes (nom, qty, prix_unitaire) depuis un texte de ticket."""
        parsed_lines: list[dict] = []
        skip_prefixes = (
            "total",
            "tva",
            "ttc",
            "ht",
            "cb",
            "carte",
            "especes",
            "espèces",
            "rendu",
            "merci",
            "ticket",
            "siret",
            "tel",
            "tél",
        )
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or len(line) < 2:
                continue
            low = _normalize_match(line)
            if any(low.startswith(p + " ") or low == p for p in skip_prefixes):
                continue

            qty = 1.0
            prix_total: float | None = None
            nom = line

            m_qty_start = re.match(
                r"^(\d+(?:[.,]\d+)?)\s*(?:x|×|\*)\s*(.+)$", line, re.IGNORECASE
            )
            if m_qty_start:
                q_val = self._parse_number_fr(m_qty_start.group(1))
                if q_val and q_val > 0:
                    qty = q_val
                nom = m_qty_start.group(2).strip()

            m_price_end = re.search(
                r"(\d+(?:[.,]\d{1,2}))\s*€?\s*$", nom
            )
            if m_price_end:
                p_val = self._parse_number_fr(m_price_end.group(1))
                if p_val is not None:
                    prix_total = p_val
                    nom = nom[: m_price_end.start()].strip(" -–—:·.")

            if not m_qty_start:
                m_qty_end = re.search(
                    r"\(?\s*(?:x|×)\s*(\d+(?:[.,]\d+)?)\s*\)?\s*$",
                    nom,
                    re.IGNORECASE,
                )
                if m_qty_end:
                    q_val = self._parse_number_fr(m_qty_end.group(1))
                    if q_val and q_val > 0:
                        qty = q_val
                        nom = nom[: m_qty_end.start()].strip(" -–—:·.")

            if not nom:
                continue

            prix_unit = (
                round(prix_total / qty, 2)
                if (prix_total is not None and qty > 0)
                else 0.0
            )
            matched = self._find_best_stock_match(nom)
            parsed_lines.append(
                {
                    "nom": nom,
                    "qty": round(qty, 2),
                    "prix_unitaire": prix_unit,
                    "stock_id": int(matched["id"]) if matched else None,
                }
            )
        return parsed_lines

    def _parse_receipt_csv(self, path: Path) -> list[dict]:
        lines: list[dict] = []
        with open(path, mode="r", encoding="utf-8-sig", errors="replace") as f:
            sample = f.read(1024)
            f.seek(0)
            delimiter = ";" if sample.count(";") >= sample.count(",") else ","
            reader = csv.DictReader(f, delimiter=delimiter)
            if reader.fieldnames:
                lower_map = {fn.strip().lower(): fn for fn in reader.fieldnames}
                col_nom = (
                    lower_map.get("produit")
                    or lower_map.get("nom")
                    or lower_map.get("article")
                    or lower_map.get("libelle")
                    or lower_map.get("libellé")
                    or lower_map.get("designation")
                    or lower_map.get("désignation")
                )
                col_qty = (
                    lower_map.get("quantite")
                    or lower_map.get("quantité")
                    or lower_map.get("qty")
                    or lower_map.get("qte")
                )
                col_prix = (
                    lower_map.get("prix_unitaire")
                    or lower_map.get("prix")
                    or lower_map.get("montant")
                    or lower_map.get("total")
                )
                if col_nom:
                    for row in reader:
                        nom = str(row.get(col_nom) or "").strip()
                        if not nom:
                            continue
                        qty_v = (
                            self._parse_number_fr(str(row.get(col_qty) or "1"))
                            if col_qty
                            else 1.0
                        )
                        qty = qty_v if (qty_v and qty_v > 0) else 1.0
                        prix_v = (
                            self._parse_number_fr(str(row.get(col_prix) or "0"))
                            if col_prix
                            else 0.0
                        )
                        prix = prix_v if prix_v is not None else 0.0
                        matched = self._find_best_stock_match(nom)
                        lines.append(
                            {
                                "nom": nom,
                                "qty": round(qty, 2),
                                "prix_unitaire": round(prix, 2),
                                "stock_id": int(matched["id"]) if matched else None,
                            }
                        )
                    return lines

        with open(path, mode="r", encoding="utf-8-sig", errors="replace") as f:
            sample = f.read(1024)
            f.seek(0)
            delimiter = ";" if sample.count(";") >= sample.count(",") else ","
            for row in csv.reader(f, delimiter=delimiter):
                if not row:
                    continue
                nom = str(row[0]).strip()
                if not nom:
                    continue
                qty_v = self._parse_number_fr(row[1]) if len(row) > 1 else 1.0
                qty = qty_v if (qty_v and qty_v > 0) else 1.0
                prix_v = self._parse_number_fr(row[2]) if len(row) > 2 else 0.0
                prix = prix_v if prix_v is not None else 0.0
                matched = self._find_best_stock_match(nom)
                lines.append(
                    {
                        "nom": nom,
                        "qty": round(qty, 2),
                        "prix_unitaire": round(prix, 2),
                        "stock_id": int(matched["id"]) if matched else None,
                    }
                )
        return lines

    def _parse_receipt_json(self, path: Path) -> tuple[list[dict], dict]:
        data = json.loads(path.read_text(encoding="utf-8"))
        meta: dict = {}
        raw_items = data
        if isinstance(data, dict):
            meta = {
                "date": str(data.get("date") or ""),
                "fournisseur": str(data.get("fournisseur") or data.get("enseigne") or ""),
                "total": data.get("total"),
            }
            raw_items = data.get("items") or data.get("lignes") or []

        lines: list[dict] = []
        if isinstance(raw_items, list):
            for it in raw_items:
                if not isinstance(it, dict):
                    continue
                nom = str(
                    it.get("nom") or it.get("produit") or it.get("article") or ""
                ).strip()
                if not nom:
                    continue
                qty_v = self._parse_number_fr(
                    str(it.get("qty") or it.get("quantite") or it.get("quantité") or "1")
                )
                qty = qty_v if (qty_v and qty_v > 0) else 1.0
                prix_v = self._parse_number_fr(
                    str(it.get("prix_unitaire") or it.get("prix") or "0")
                )
                prix = prix_v if prix_v is not None else 0.0
                matched = self._find_best_stock_match(nom)
                lines.append(
                    {
                        "nom": nom,
                        "qty": round(qty, 2),
                        "prix_unitaire": round(prix, 2),
                        "stock_id": int(matched["id"]) if matched else None,
                    }
                )
        return lines, meta

    def _extract_text_from_file(self, path: Path) -> str:
        ext = path.suffix.lower()
        if ext in (".txt", ".log", ".md"):
            return path.read_text(encoding="utf-8", errors="replace")
        if ext == ".pdf":
            if not HAS_PYPDF:
                raise RuntimeError(
                    "Installez 'pypdf' pour extraire le texte d'un PDF, ou collez le texte manuellement."
                )
            reader = PdfReader(str(path))
            return "\n".join((page.extract_text() or "") for page in reader.pages)
        if ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff"):
            if not HAS_PIL or not HAS_TESSERACT:
                raise RuntimeError(
                    "Pour lire une photo/image automatiquement, installez 'Pillow' et 'pytesseract' (+ Tesseract OCR sur le système). Vous pouvez aussi coller le texte ou saisir les lignes."
                )
            img = Image.open(path)
            return pytesseract.image_to_string(img, lang="fra+eng")
        raise RuntimeError(f"Format non pris en charge : {ext}")

    def import_receipt_file(self):
        if not self.stock_cache:
            try:
                self.stock_cache = self.db.get_stocks("Toutes")
            except SupabaseError:
                self.stock_cache = []

        filetypes = [
            (
                "Tickets (CSV, TXT, JSON, PDF, Images)",
                "*.csv *.txt *.json *.pdf *.png *.jpg *.jpeg *.webp",
            ),
            ("Fichiers CSV", "*.csv"),
            ("Fichiers texte", "*.txt"),
            ("Fichiers JSON", "*.json"),
            ("Images", "*.png *.jpg *.jpeg *.webp"),
            ("Tous les fichiers", "*.*"),
        ]
        filepath = filedialog.askopenfilename(
            title="Importer un ticket de caisse",
            filetypes=filetypes,
        )
        if not filepath:
            return

        path = Path(filepath)
        ext = path.suffix.lower()

        try:
            if ext == ".csv":
                parsed = self._parse_receipt_csv(path)
            elif ext == ".json":
                parsed, meta = self._parse_receipt_json(path)
                if meta.get("date") and re.match(r"^\d{4}-\d{2}-\d{2}$", meta["date"]):
                    self.rc_date.delete(0, "end")
                    self.rc_date.insert(0, meta["date"])
                if meta.get("fournisseur"):
                    self.rc_fournisseur.delete(0, "end")
                    self.rc_fournisseur.insert(0, meta["fournisseur"])
                if meta.get("total") is not None:
                    self.rc_total.delete(0, "end")
                    self.rc_total.insert(0, str(meta["total"]))
            else:
                extracted = self._extract_text_from_file(path)
                parsed = self._parse_receipt_lines_from_text(extracted)
        except Exception as exc:
            messagebox.showerror("Import impossible", str(exc))
            return

        self.receipt_lines = parsed
        self.receipt_source_file = path.name
        self.lbl_receipt_source.configure(text=f"Source : {path.name}")
        self._render_receipt_lines()

        if not parsed:
            messagebox.showinfo(
                "Aucune ligne détectée",
                "Le fichier a été lu mais aucune ligne article n'a été reconnue. Vous pouvez ajouter ou coller des lignes manuellement.",
            )

    def _open_paste_receipt_dialog(self):
        if not self.stock_cache:
            try:
                self.stock_cache = self.db.get_stocks("Toutes")
            except SupabaseError:
                self.stock_cache = []

        dialog = ctk.CTkToplevel(self)
        dialog.title("Coller le texte d'un ticket de caisse")
        dialog.geometry("500x360")
        dialog.configure(fg_color=PALETTE["bg_app"])
        dialog.grab_set()
        dialog.grid_columnconfigure(0, weight=1)
        dialog.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            dialog,
            text="Collez les lignes du ticket (ex. « 2x Café grains 14.50 » ou « Lait entier 1.35 ») :",
            font=ctk.CTkFont(size=12, weight="bold"),
            wraplength=460,
            justify="left",
        ).grid(row=0, column=0, padx=16, pady=(14, 6), sticky="w")

        txt_area = ctk.CTkTextbox(
            dialog,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
            border_width=1,
        )
        txt_area.grid(row=1, column=0, padx=16, pady=4, sticky="nsew")

        def apply_text():
            raw = txt_area.get("1.0", "end").strip()
            if not raw:
                messagebox.showwarning(
                    "Texte vide", "Collez au moins une ligne de ticket.", parent=dialog
                )
                return
            self.receipt_lines = self._parse_receipt_lines_from_text(raw)
            self.receipt_source_file = "Texte collé"
            self.lbl_receipt_source.configure(text="Source : Texte collé")
            dialog.destroy()
            self._render_receipt_lines()

        ctk.CTkButton(
            dialog,
            text="Analyser les lignes",
            height=36,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=apply_text,
        ).grid(row=2, column=0, padx=16, pady=12, sticky="e")

    def _compute_receipt_total(self) -> float:
        return sum(
            float(l.get("qty", 0)) * float(l.get("prix_unitaire", 0))
            for l in self.receipt_lines
        )

    def _refresh_receipt_summary(self):
        calc_total = self._compute_receipt_total()
        self.lbl_receipt_summary.configure(
            text=f"{len(self.receipt_lines)} ligne(s) • Total calculé : {calc_total:,.2f} €".replace(
                ",", " "
            )
        )

    def _render_receipt_lines(self):
        for w in self.rc_lines_scroll.winfo_children():
            w.destroy()

        if not self.receipt_lines:
            ctk.CTkLabel(
                self.rc_lines_scroll,
                text="Importez un fichier ticket (CSV, TXT, JSON, PDF, image) ou cliquez sur « + Ajouter une ligne ».",
                text_color=PALETTE["text_muted"],
            ).pack(pady=32)
            self._refresh_receipt_summary()
            return

        stock_options = ["[+ Créer nouvel article]"] + [
            f"#{s['id']} — {s['nom']} ({s['unite']})" for s in self.stock_cache
        ]
        id_to_label = {
            int(s["id"]): f"#{s['id']} — {s['nom']} ({s['unite']})"
            for s in self.stock_cache
        }
        label_to_id = {v: k for k, v in id_to_label.items()}

        for idx, line in enumerate(self.receipt_lines):
            row = ctk.CTkFrame(
                self.rc_lines_scroll,
                fg_color=PALETTE["bg_soft"],
                corner_radius=10,
                border_width=1,
                border_color=PALETTE["border"],
            )
            row.pack(fill="x", pady=3, padx=4)
            row.grid_columnconfigure(0, weight=2)
            row.grid_columnconfigure(3, weight=2)

            e_nom = ctk.CTkEntry(
                row,
                placeholder_text="Désignation ticket",
                fg_color=PALETTE["bg_input"],
                border_color=PALETTE["border"],
            )
            e_nom.insert(0, str(line.get("nom", "")))
            e_nom.grid(row=0, column=0, padx=(8, 4), pady=6, sticky="ew")
            e_nom.bind(
                "<KeyRelease>",
                lambda _e, i=idx, w=e_nom: self._on_receipt_line_edit(
                    i, "nom", w.get()
                ),
            )

            e_qty = ctk.CTkEntry(
                row,
                width=74,
                placeholder_text="Qté",
                fg_color=PALETTE["bg_input"],
                border_color=PALETTE["border"],
            )
            e_qty.insert(0, self._format_qty(float(line.get("qty", 1.0))))
            e_qty.grid(row=0, column=1, padx=4, pady=6)
            e_qty.bind(
                "<KeyRelease>",
                lambda _e, i=idx, w=e_qty: self._on_receipt_line_edit(
                    i, "qty", w.get()
                ),
            )

            e_prix = ctk.CTkEntry(
                row,
                width=84,
                placeholder_text="PU €",
                fg_color=PALETTE["bg_input"],
                border_color=PALETTE["border"],
            )
            e_prix.insert(0, f"{float(line.get('prix_unitaire', 0.0)):.2f}")
            e_prix.grid(row=0, column=2, padx=4, pady=6)
            e_prix.bind(
                "<KeyRelease>",
                lambda _e, i=idx, w=e_prix: self._on_receipt_line_edit(
                    i, "prix_unitaire", w.get()
                ),
            )

            cb_match = ctk.CTkComboBox(
                row,
                values=stock_options,
                fg_color=PALETTE["bg_input"],
                border_color=PALETTE["border"],
            )
            cur_sid = line.get("stock_id")
            cb_match.set(
                id_to_label.get(int(cur_sid), "[+ Créer nouvel article]")
                if cur_sid is not None
                else "[+ Créer nouvel article]"
            )
            cb_match.grid(row=0, column=3, padx=4, pady=6, sticky="ew")
            cb_match.configure(
                command=lambda choice, i=idx, mapping=label_to_id: self._on_receipt_match_change(
                    i, choice, mapping
                )
            )

            ctk.CTkButton(
                row,
                text="✕",
                width=30,
                height=28,
                corner_radius=7,
                fg_color="#7F1D1D",
                hover_color="#991B1B",
                command=lambda i=idx: self._remove_receipt_line(i),
            ).grid(row=0, column=4, padx=(4, 8), pady=6)

        self._refresh_receipt_summary()

    def _on_receipt_line_edit(self, idx: int, field: str, raw_val: str):
        if idx >= len(self.receipt_lines):
            return
        if field == "nom":
            self.receipt_lines[idx]["nom"] = raw_val
        elif field == "qty":
            val = self._parse_number_fr(raw_val)
            self.receipt_lines[idx]["qty"] = val if (val is not None and val >= 0) else 0.0
            self._refresh_receipt_summary()
        elif field == "prix_unitaire":
            val = self._parse_number_fr(raw_val)
            self.receipt_lines[idx]["prix_unitaire"] = (
                val if (val is not None and val >= 0) else 0.0
            )
            self._refresh_receipt_summary()

    def _on_receipt_match_change(
        self, idx: int, choice: str, label_to_id: dict[str, int]
    ):
        if idx >= len(self.receipt_lines):
            return
        self.receipt_lines[idx]["stock_id"] = label_to_id.get(choice)

    def _remove_receipt_line(self, idx: int):
        if 0 <= idx < len(self.receipt_lines):
            self.receipt_lines.pop(idx)
            self._render_receipt_lines()

    def apply_receipt_to_stock(self):
        if not self.receipt_lines:
            messagebox.showwarning(
                "Aucune ligne", "Ajoutez ou importez au moins une ligne de ticket."
            )
            return

        date_str = self.rc_date.get().strip() or datetime.now().strftime("%Y-%m-%d")
        try:
            datetime.strptime(date_str, "%Y-%m-%d")
        except ValueError:
            messagebox.showerror(
                "Date invalide", "Utilisez le format AAAA-MM-JJ pour la date du ticket."
            )
            return

        fournisseur = self.rc_fournisseur.get().strip() or "Ticket de caisse"
        default_cat = self.rc_default_cat.get().strip() or self.CATEGORIES_STOCKS[0]
        username = self.current_user["username"]

        stock_by_id = {int(s["id"]): s for s in self.stock_cache}
        processed_count = 0

        try:
            for line in self.receipt_lines:
                nom = str(line.get("nom") or "").strip()
                qty = float(line.get("qty") or 0.0)
                if not nom or qty <= 0:
                    continue

                sid = line.get("stock_id")
                if sid is not None and int(sid) in stock_by_id:
                    target = stock_by_id[int(sid)]
                    new_qty = round(float(target.get("quantite", 0.0)) + qty, 2)
                    self.db.update_stock_quantity(int(sid), new_qty, updated_by=username)
                    target["quantite"] = new_qty
                else:
                    created = self.db.add_stock_item(
                        nom=nom,
                        categorie=default_cat,
                        quantite=round(qty, 2),
                        unite="unité(s)",
                        seuil_alerte=3.0,
                        updated_by=username,
                    )
                    if created and created.get("id") is not None:
                        stock_by_id[int(created["id"])] = created
                processed_count += 1

            if processed_count == 0:
                messagebox.showwarning(
                    "Lignes incomplètes",
                    "Vérifiez qu'au moins une ligne a un nom et une quantité > 0.",
                )
                return

            manual_total = self._parse_number_fr(self.rc_total.get())
            calc_total = self._compute_receipt_total()
            final_total = (
                round(manual_total, 2)
                if (manual_total is not None and manual_total > 0)
                else round(calc_total, 2)
            )

            if self.rc_record_depense.get() == 1 and final_total > 0:
                libelle_tx = f"Ticket {fournisseur} ({processed_count} article(s))"
                if self.receipt_source_file:
                    libelle_tx += f" [{self.receipt_source_file}]"
                self.db.add_transaction(
                    date=date_str,
                    tx_type="Dépense",
                    categorie=self.rc_depense_cat.get().strip()
                    or self.CATEGORIES_DEPENSES[0],
                    libelle=libelle_tx[:180],
                    montant=final_total,
                    created_by=username,
                )

            self.db.record_receipt_if_table_exists(
                {
                    "date": date_str,
                    "fournisseur": fournisseur,
                    "source_file": self.receipt_source_file,
                    "total": final_total,
                    "items": self.receipt_lines,
                    "created_by": username,
                }
            )
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        self._clear_receipt_lines()
        self.refresh_stocks()
        self.refresh_transactions()
        messagebox.showinfo(
            "Ticket intégré",
            f"{processed_count} ligne(s) intégrée(s) aux stocks ({fournisseur}).",
        )

    def add_stock_item(self):
        nom = self.st_nom.get().strip()
        categorie = self.st_categorie.get().strip()
        unite = self.st_unite.get().strip() or "unité(s)"

        if not nom:
            messagebox.showwarning("Champ requis", "Indiquez le nom du produit.")
            return

        try:
            qte = self._parse_optional_amount(self.st_quantite.get(), "la quantité")
            seuil = self._parse_optional_amount(
                self.st_seuil.get(), "le seuil d'alerte"
            )
            if qte is None:
                qte = 0.0
            if seuil is None:
                seuil = 0.0
        except ValueError as exc:
            messagebox.showerror("Valeur invalide", str(exc))
            return

        try:
            self.db.add_stock_item(
                nom=nom,
                categorie=categorie,
                quantite=qte,
                unite=unite,
                seuil_alerte=seuil,
                updated_by=self.current_user["username"],
            )
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        self.st_nom.delete(0, "end")
        self.st_quantite.delete(0, "end")
        self.refresh_stocks()

    def _adjust_stock(self, item: dict, delta: float):
        new_qty = max(0.0, float(item["quantite"]) + delta)
        try:
            self.db.update_stock_quantity(
                item["id"], new_qty, updated_by=self.current_user["username"]
            )
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return
        self.refresh_stocks()

    def _set_stock_dialog(self, item: dict):
        dialog = ctk.CTkToplevel(self)
        dialog.title(f"Inventaire — {item['nom']}")
        dialog.geometry("350x185")
        dialog.configure(fg_color=PALETTE["bg_app"])
        dialog.grab_set()
        dialog.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            dialog,
            text=f"Nouvelle quantité pour {item['nom']} ({item['unite']})",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, padx=16, pady=(16, 8))

        e_qty = ctk.CTkEntry(
            dialog,
            placeholder_text="Quantité exacte",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        e_qty.insert(0, str(item["quantite"]))
        e_qty.grid(row=1, column=0, padx=24, pady=6, sticky="ew")

        def save_qty():
            try:
                val = self._parse_optional_amount(e_qty.get(), "la quantité")
                if val is None:
                    raise ValueError("Entrez une quantité >= 0.")
            except ValueError as exc:
                messagebox.showerror("Quantité invalide", str(exc), parent=dialog)
                return
            try:
                self.db.update_stock_quantity(
                    item["id"], val, updated_by=self.current_user["username"]
                )
            except SupabaseError as exc:
                messagebox.showerror("Erreur Supabase", str(exc), parent=dialog)
                return
            dialog.destroy()
            self.refresh_stocks()

        ctk.CTkButton(
            dialog,
            text="Mettre à jour",
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=save_qty,
        ).grid(row=2, column=0, padx=24, pady=12)

    def _delete_stock_item(self, stock_id: int):
        if not self.is_admin:
            messagebox.showwarning(
                "Accès refusé", "Seul un administrateur peut supprimer un produit."
            )
            return
        try:
            self.db.delete_stock_item(stock_id)
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return
        self.refresh_stocks()

    @staticmethod
    def _format_qty(val: float) -> str:
        return f"{int(val)}" if float(val).is_integer() else f"{val:.2f}"

    def refresh_stocks(self):
        try:
            all_items = self.db.get_stocks("Toutes")
            filtered = self.db.get_stocks(self.st_filter_cat.get())
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        self.stock_cache = all_items
        total_count = len(all_items)
        rupture_count = sum(1 for i in all_items if float(i["quantite"]) <= 0)
        alerte_count = sum(
            1
            for i in all_items
            if 0 < float(i["quantite"]) <= float(i["seuil_alerte"])
        )

        self.lbl_stock_total.configure(text=str(total_count))
        self.lbl_stock_alerte.configure(text=str(alerte_count))
        self.lbl_stock_rupture.configure(text=str(rupture_count))

        if self.st_only_alert.get() == 1:
            filtered = [
                i
                for i in filtered
                if float(i["quantite"]) <= float(i["seuil_alerte"])
            ]

        for widget in self.st_scroll.winfo_children():
            widget.destroy()

        if not filtered:
            ctk.CTkLabel(
                self.st_scroll,
                text="Aucun produit trouvé pour ce filtre.",
                text_color=PALETTE["text_muted"],
            ).pack(pady=24)
            return

        for item in filtered:
            qty = float(item["quantite"])
            seuil = float(item["seuil_alerte"])

            if qty <= 0:
                status_txt = "RUPTURE"
                status_col = PALETTE["danger"]
            elif qty <= seuil:
                status_txt = "STOCK BAS"
                status_col = PALETTE["warning"]
            else:
                status_txt = "OK"
                status_col = PALETTE["success"]

            row = ctk.CTkFrame(
                self.st_scroll,
                fg_color=PALETTE["bg_soft"],
                corner_radius=10,
                border_width=1,
                border_color=PALETTE["border"],
            )
            row.pack(fill="x", pady=4, padx=4)
            row.grid_columnconfigure(1, weight=1)

            ctk.CTkLabel(
                row,
                text=status_txt,
                font=ctk.CTkFont(size=11, weight="bold"),
                text_color=status_col,
                width=85,
                anchor="w",
            ).grid(row=0, column=0, padx=(12, 6), pady=8)

            maj_info = (
                f" (màj : {item['updated_by']})" if item.get("updated_by") else ""
            )
            ctk.CTkLabel(
                row,
                text=f"{item['nom']}  [{item['categorie']}]{maj_info}",
                font=ctk.CTkFont(size=13, weight="bold"),
                anchor="w",
            ).grid(row=0, column=1, padx=6, pady=8, sticky="ew")

            ctk.CTkLabel(
                row,
                text=f"{self._format_qty(qty)} {item['unite']}  (seuil : {self._format_qty(seuil)})",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=status_col,
                width=190,
                anchor="e",
            ).grid(row=0, column=2, padx=8, pady=8)

            ctk.CTkButton(
                row,
                text="-1",
                width=42,
                height=26,
                corner_radius=7,
                fg_color=PALETTE["bg_card"],
                hover_color=PALETTE["bg_card_hover"],
                command=lambda it=item: self._adjust_stock(it, -1.0),
            ).grid(row=0, column=3, padx=2, pady=8)

            ctk.CTkButton(
                row,
                text="+1",
                width=42,
                height=26,
                corner_radius=7,
                fg_color=PALETTE["accent"],
                hover_color=PALETTE["accent_hover"],
                command=lambda it=item: self._adjust_stock(it, 1.0),
            ).grid(row=0, column=4, padx=2, pady=8)

            ctk.CTkButton(
                row,
                text="Saisir",
                width=60,
                height=26,
                corner_radius=7,
                fg_color="transparent",
                border_width=1,
                border_color=PALETTE["border"],
                command=lambda it=item: self._set_stock_dialog(it),
            ).grid(row=0, column=5, padx=4, pady=8)

            if self.is_admin:
                ctk.CTkButton(
                    row,
                    text="Suppr.",
                    width=62,
                    height=26,
                    corner_radius=7,
                    fg_color="#7F1D1D",
                    hover_color="#991B1B",
                    command=lambda sid=item["id"]: self._delete_stock_item(sid),
                ).grid(row=0, column=6, padx=(4, 10), pady=8)

    def export_stocks_csv(self):
        if not self.is_admin:
            messagebox.showwarning("Accès refusé", "Réservé aux administrateurs.")
            return

        filepath = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("Fichiers CSV", "*.csv")],
            initialfile=f"stocks_cafe_{datetime.now().strftime('%Y%m%d')}.csv",
        )
        if not filepath:
            return

        try:
            rows = self.db.get_stocks("Toutes")
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        with open(filepath, mode="w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f, delimiter=";")
            writer.writerow(
                [
                    "ID",
                    "Produit",
                    "Catégorie",
                    "Quantité",
                    "Unité",
                    "Seuil alerte",
                    "Dernière màj par",
                ]
            )
            for r in rows:
                writer.writerow(
                    [
                        r["id"],
                        r["nom"],
                        r["categorie"],
                        r["quantite"],
                        r["unite"],
                        r["seuil_alerte"],
                        r.get("updated_by") or "",
                    ]
                )
        messagebox.showinfo("Export réussi", f"Export enregistré :\n{filepath}")

    # -------------------- VUE ADMINISTRATION (ADMIN ONLY) --------------------

    def _build_admin_view(self):
        create_card = ctk.CTkFrame(
            self.admin_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        create_card.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        create_card.grid_columnconfigure((0, 1, 2, 3), weight=1)

        ctk.CTkLabel(
            create_card,
            text="Créer un compte utilisateur ou administrateur",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, columnspan=4, padx=14, pady=(10, 6), sticky="w")

        self.new_u_fullname = ctk.CTkEntry(
            create_card,
            placeholder_text="Nom complet (ex. Marie Dupont)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.new_u_fullname.grid(row=1, column=0, padx=(14, 6), pady=8, sticky="ew")

        self.new_u_username = ctk.CTkEntry(
            create_card,
            placeholder_text="Identifiant (ex. marie)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.new_u_username.grid(row=1, column=1, padx=6, pady=8, sticky="ew")

        self.new_u_password = ctk.CTkEntry(
            create_card,
            placeholder_text="Mot de passe",
            show="*",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.new_u_password.grid(row=1, column=2, padx=6, pady=8, sticky="ew")

        self.new_u_role = ctk.CTkComboBox(
            create_card,
            values=["user", "admin"],
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.new_u_role.set("user")
        self.new_u_role.grid(row=1, column=3, padx=(6, 14), pady=8, sticky="ew")

        ctk.CTkButton(
            create_card,
            text="+ Créer le compte",
            corner_radius=9,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=self.create_user_admin,
        ).grid(row=2, column=3, padx=(6, 14), pady=(0, 12), sticky="e")

        users_card = ctk.CTkFrame(
            self.admin_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        users_card.grid(row=1, column=0, sticky="nsew")
        users_card.grid_columnconfigure(0, weight=1)
        users_card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            users_card,
            text="Utilisateurs enregistrés",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, padx=14, pady=(10, 6), sticky="w")

        self.users_scroll = ctk.CTkScrollableFrame(users_card, fg_color="transparent")
        self.users_scroll.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        self.users_scroll.grid_columnconfigure(0, weight=1)

    def create_user_admin(self):
        full_name = self.new_u_fullname.get().strip()
        username = self.new_u_username.get().strip().lower()
        password = self.new_u_password.get()
        role = self.new_u_role.get()

        if len(username) < 2:
            messagebox.showwarning(
                "Identifiant requis", "Entrez un identifiant (2 car. min.)."
            )
            return
        if len(password) < 6:
            messagebox.showwarning(
                "Mot de passe trop court",
                "Le mot de passe doit contenir au moins 6 caractères.",
            )
            return

        try:
            self.db.create_user(username, full_name or username, password, role=role)
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        self.new_u_fullname.delete(0, "end")
        self.new_u_username.delete(0, "end")
        self.new_u_password.delete(0, "end")
        self.refresh_users()
        messagebox.showinfo("Compte créé", f"Utilisateur '{username}' ({role}) ajouté.")

    def _toggle_user_active(self, user_row: dict):
        if user_row["id"] == self.current_user["id"]:
            messagebox.showwarning(
                "Action refusée", "Vous ne pouvez pas désactiver votre propre compte."
            )
            return
        try:
            self.db.set_user_active(
                user_row["id"], not bool(user_row.get("is_active", True))
            )
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return
        self.refresh_users()

    def _toggle_user_role(self, user_row: dict):
        if user_row["id"] == self.current_user["id"]:
            messagebox.showwarning(
                "Action refusée",
                "Vous ne pouvez pas rétrograder votre propre compte ici.",
            )
            return
        new_role = "user" if user_row.get("role") == "admin" else "admin"
        try:
            self.db.set_user_role(user_row["id"], new_role)
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return
        self.refresh_users()

    def _reset_password_dialog(self, user_row: dict):
        dialog = ctk.CTkToplevel(self)
        dialog.title(f"Nouveau mot de passe — {user_row['username']}")
        dialog.geometry("360x180")
        dialog.configure(fg_color=PALETTE["bg_app"])
        dialog.grab_set()
        dialog.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            dialog,
            text=f"Réinitialiser le mot de passe de {user_row['username']}",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).grid(row=0, column=0, padx=16, pady=(16, 8))

        e_pwd = ctk.CTkEntry(
            dialog,
            placeholder_text="Nouveau mot de passe (min. 6 car.)",
            show="*",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        e_pwd.grid(row=1, column=0, padx=20, pady=6, sticky="ew")

        def save_pwd():
            pwd = e_pwd.get()
            if len(pwd) < 6:
                messagebox.showwarning(
                    "Trop court", "6 caractères minimum.", parent=dialog
                )
                return
            try:
                self.db.reset_user_password(user_row["id"], pwd)
            except SupabaseError as exc:
                messagebox.showerror("Erreur Supabase", str(exc), parent=dialog)
                return
            dialog.destroy()
            messagebox.showinfo("Mis à jour", "Mot de passe modifié.")

        ctk.CTkButton(
            dialog,
            text="Enregistrer",
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=save_pwd,
        ).grid(row=2, column=0, padx=20, pady=12)

    def _delete_user_admin(self, user_row: dict):
        if user_row["id"] == self.current_user["id"]:
            messagebox.showwarning(
                "Action refusée", "Vous ne pouvez pas supprimer votre propre compte."
            )
            return
        if not messagebox.askyesno(
            "Confirmation",
            f"Supprimer définitivement le compte '{user_row['username']}' ?",
        ):
            return
        try:
            self.db.delete_user(user_row["id"])
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return
        self.refresh_users()

    def refresh_users(self):
        if not self.is_admin:
            return
        for widget in self.users_scroll.winfo_children():
            widget.destroy()

        try:
            users = self.db.get_all_users()
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        for u in users:
            row = ctk.CTkFrame(
                self.users_scroll,
                fg_color=PALETTE["bg_soft"],
                corner_radius=10,
                border_width=1,
                border_color=PALETTE["border"],
            )
            row.pack(fill="x", pady=4, padx=4)
            row.grid_columnconfigure(1, weight=1)

            status_txt = "Actif" if u.get("is_active", True) else "Désactivé"
            ctk.CTkLabel(
                row,
                text=f"{u['username']} ({u['full_name']})",
                font=ctk.CTkFont(size=13, weight="bold"),
                anchor="w",
            ).grid(row=0, column=0, padx=(10, 6), pady=8)

            ctk.CTkLabel(
                row,
                text=f"Rôle : {u['role']} • {status_txt}",
                font=ctk.CTkFont(size=12),
                text_color=PALETTE["text_muted"],
                anchor="w",
            ).grid(row=0, column=1, padx=6, pady=8, sticky="ew")

            ctk.CTkButton(
                row,
                text="Changer rôle",
                width=105,
                height=26,
                corner_radius=7,
                fg_color=PALETTE["accent"],
                hover_color=PALETTE["accent_hover"],
                command=lambda usr=u: self._toggle_user_role(usr),
            ).grid(row=0, column=2, padx=3, pady=8)

            ctk.CTkButton(
                row,
                text="Mdp",
                width=55,
                height=26,
                corner_radius=7,
                fg_color=PALETTE["bg_card"],
                hover_color=PALETTE["bg_card_hover"],
                command=lambda usr=u: self._reset_password_dialog(usr),
            ).grid(row=0, column=3, padx=3, pady=8)

            ctk.CTkButton(
                row,
                text="Activer/Désact.",
                width=115,
                height=26,
                corner_radius=7,
                fg_color=PALETTE["bg_card"],
                hover_color=PALETTE["bg_card_hover"],
                command=lambda usr=u: self._toggle_user_active(usr),
            ).grid(row=0, column=4, padx=3, pady=8)

            ctk.CTkButton(
                row,
                text="Suppr.",
                width=65,
                height=26,
                corner_radius=7,
                fg_color="#7F1D1D",
                hover_color="#991B1B",
                command=lambda usr=u: self._delete_user_admin(usr),
            ).grid(row=0, column=5, padx=(3, 10), pady=8)

    # -------------------- VUE AGENDA STYLE OUTLOOK --------------------

    def _build_agenda_view(self):
        top_bar = ctk.CTkFrame(
            self.agenda_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        top_bar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))
        top_bar.grid_columnconfigure(4, weight=1)

        ctk.CTkButton(
            top_bar,
            text="Aujourd'hui",
            width=95,
            corner_radius=9,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=self.go_today,
        ).grid(row=0, column=0, padx=(12, 4), pady=8)

        ctk.CTkButton(
            top_bar,
            text="<",
            width=36,
            corner_radius=9,
            fg_color=PALETTE["bg_soft"],
            hover_color=PALETTE["bg_card_hover"],
            command=lambda: self.shift_period(-1),
        ).grid(row=0, column=1, padx=2, pady=8)

        ctk.CTkButton(
            top_bar,
            text=">",
            width=36,
            corner_radius=9,
            fg_color=PALETTE["bg_soft"],
            hover_color=PALETTE["bg_card_hover"],
            command=lambda: self.shift_period(1),
        ).grid(row=0, column=2, padx=(2, 10), pady=8)

        self.lbl_period_title = ctk.CTkLabel(
            top_bar,
            text="",
            font=ctk.CTkFont(size=16, weight="bold"),
        )
        self.lbl_period_title.grid(row=0, column=3, padx=6, pady=8, sticky="w")

        self.perm_filter_personne = ctk.CTkOptionMenu(
            top_bar,
            values=["Tous"],
            width=155,
            fg_color=PALETTE["bg_soft"],
            button_color=PALETTE["bg_card_hover"],
            command=lambda _: self.refresh_agenda_grid(),
        )
        self.perm_filter_personne.set("Tous")
        self.perm_filter_personne.grid(row=0, column=5, padx=6, pady=8)

        self.view_mode_seg = ctk.CTkSegmentedButton(
            top_bar,
            values=["Semaine", "Jour"],
            corner_radius=9,
            selected_color=PALETTE["accent"],
            selected_hover_color=PALETTE["accent_hover"],
            unselected_color=PALETTE["bg_soft"],
            unselected_hover_color=PALETTE["bg_card_hover"],
            command=self._on_mode_change,
        )
        self.view_mode_seg.set("Semaine")
        self.view_mode_seg.grid(row=0, column=6, padx=(6, 12), pady=8)

        calendar_panel = ctk.CTkFrame(
            self.agenda_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        calendar_panel.grid(row=1, column=0, sticky="nsew", padx=(0, 8))
        calendar_panel.grid_columnconfigure(0, weight=1)
        calendar_panel.grid_rowconfigure(1, weight=1)

        self.days_header_frame = ctk.CTkFrame(
            calendar_panel, fg_color="transparent"
        )
        self.days_header_frame.grid(
            row=0, column=0, sticky="ew", padx=6, pady=(6, 2)
        )

        grid_container = ctk.CTkFrame(calendar_panel, fg_color="transparent")
        grid_container.grid(row=1, column=0, sticky="nsew", padx=6, pady=(0, 6))
        grid_container.grid_columnconfigure(0, weight=1)
        grid_container.grid_rowconfigure(0, weight=1)

        self.cal_canvas = ctk.CTkCanvas(
            grid_container, highlightthickness=0, borderwidth=0
        )
        self.cal_canvas.grid(row=0, column=0, sticky="nsew")

        v_scroll = ctk.CTkScrollbar(
            grid_container, orientation="vertical", command=self.cal_canvas.yview
        )
        v_scroll.grid(row=0, column=1, sticky="ns")
        self.cal_canvas.configure(yscrollcommand=v_scroll.set)

        self.cal_canvas.bind("<Configure>", lambda _e: self.refresh_agenda_grid())

        right_panel = ctk.CTkScrollableFrame(
            self.agenda_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        right_panel.grid(row=1, column=1, sticky="nsew", padx=(8, 0))
        right_panel.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            right_panel,
            text="Fin de permanence",
            font=ctk.CTkFont(size=16, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=(8, 6), sticky="w")

        today_str = datetime.now().strftime("%Y-%m-%d")

        ctk.CTkLabel(
            right_panel,
            text="Personne ayant tenu la permanence",
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
        ).grid(row=1, column=0, padx=12, pady=(2, 0), sticky="w")

        self.perm_benevole = ctk.CTkEntry(
            right_panel,
            placeholder_text="Prénom et Nom",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.perm_benevole.grid(row=2, column=0, padx=12, pady=(2, 6), sticky="ew")

        row_dt = ctk.CTkFrame(right_panel, fg_color="transparent")
        row_dt.grid(row=3, column=0, padx=12, pady=4, sticky="ew")
        row_dt.grid_columnconfigure((0, 1), weight=1)

        self.perm_date = ctk.CTkEntry(
            row_dt,
            placeholder_text="AAAA-MM-JJ",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.perm_date.insert(0, today_str)
        self.perm_date.grid(row=0, column=0, padx=(0, 4), sticky="ew")

        self.perm_type = ctk.CTkComboBox(
            row_dt,
            values=self.TYPES_PERMANENCE,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.perm_type.set(self.TYPES_PERMANENCE[2])
        self.perm_type.grid(row=0, column=1, padx=(4, 0), sticky="ew")

        row_hr = ctk.CTkFrame(right_panel, fg_color="transparent")
        row_hr.grid(row=4, column=0, padx=12, pady=4, sticky="ew")
        row_hr.grid_columnconfigure((0, 1), weight=1)

        self.perm_heure_debut = ctk.CTkEntry(
            row_hr,
            placeholder_text="Début (14:00)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.perm_heure_debut.insert(0, "14:00")
        self.perm_heure_debut.grid(row=0, column=0, padx=(0, 4), sticky="ew")

        self.perm_heure_fin = ctk.CTkEntry(
            row_hr,
            placeholder_text="Fin (18:00)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.perm_heure_fin.insert(0, "18:00")
        self.perm_heure_fin.grid(row=0, column=1, padx=(4, 0), sticky="ew")

        ctk.CTkLabel(
            right_panel,
            text="Caisse constatée en fin de créneau (€, optionnel)",
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
        ).grid(row=5, column=0, padx=12, pady=(4, 0), sticky="w")

        self.perm_caisse = ctk.CTkEntry(
            right_panel,
            placeholder_text="Ex. 120.50 (laisser vide si non compté)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.perm_caisse.grid(row=6, column=0, padx=12, pady=(2, 6), sticky="ew")

        ctk.CTkLabel(
            right_panel,
            text="Bilan / stocks / remarques pour le créneau suivant",
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
        ).grid(row=7, column=0, padx=12, pady=(4, 0), sticky="w")

        self.perm_notes = ctk.CTkTextbox(
            right_panel,
            height=76,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
            border_width=1,
        )
        self.perm_notes.grid(row=8, column=0, padx=12, pady=(2, 8), sticky="ew")

        tx_box = ctk.CTkFrame(
            right_panel,
            fg_color=PALETTE["bg_soft"],
            corner_radius=10,
            border_width=1,
            border_color=PALETTE["border"],
        )
        tx_box.grid(row=9, column=0, padx=12, pady=6, sticky="ew")
        tx_box.grid_columnconfigure(0, weight=1)

        self.perm_tx_enabled = ctk.CTkCheckBox(
            tx_box,
            text="Enregistrer une opération compta",
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=self._toggle_perm_tx_fields,
        )
        self.perm_tx_enabled.grid(row=0, column=0, padx=10, pady=(8, 4), sticky="w")

        self.perm_tx_type = ctk.CTkSegmentedButton(
            tx_box,
            values=["Recette", "Dépense"],
            selected_color=PALETTE["accent"],
            selected_hover_color=PALETTE["accent_hover"],
            unselected_color=PALETTE["bg_card"],
            unselected_hover_color=PALETTE["bg_card_hover"],
            command=self._on_perm_tx_type_change,
        )
        self.perm_tx_type.set("Recette")
        self.perm_tx_type.grid(row=1, column=0, padx=10, pady=4, sticky="ew")

        self.perm_tx_cat = ctk.CTkComboBox(
            tx_box,
            values=self.CATEGORIES_RECETTES,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.perm_tx_cat.set(self.CATEGORIES_RECETTES[0])
        self.perm_tx_cat.grid(row=2, column=0, padx=10, pady=4, sticky="ew")

        self.perm_tx_libelle = ctk.CTkEntry(
            tx_box,
            placeholder_text="Libellé (ex. Caisse après-midi)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.perm_tx_libelle.grid(row=3, column=0, padx=10, pady=4, sticky="ew")

        self.perm_tx_montant = ctk.CTkEntry(
            tx_box,
            placeholder_text="Montant (€)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.perm_tx_montant.grid(row=4, column=0, padx=10, pady=(4, 10), sticky="ew")

        self._toggle_perm_tx_fields()

        ctk.CTkButton(
            right_panel,
            text="+ Enregistrer la permanence",
            height=38,
            corner_radius=10,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=self.add_permanence,
        ).grid(row=10, column=0, padx=12, pady=(6, 10), sticky="ew")

        self.detail_card = ctk.CTkFrame(
            right_panel,
            fg_color=PALETTE["bg_soft"],
            corner_radius=10,
            border_width=1,
            border_color=PALETTE["border"],
        )
        self.detail_card.grid(row=11, column=0, padx=12, pady=(4, 12), sticky="ew")
        self.detail_card.grid_columnconfigure(0, weight=1)

        self.lbl_detail_title = ctk.CTkLabel(
            self.detail_card,
            text="Cliquez sur un créneau dans l'agenda",
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor="w",
        )
        self.lbl_detail_title.grid(row=0, column=0, padx=10, pady=(8, 2), sticky="ew")

        self.lbl_detail_body = ctk.CTkLabel(
            self.detail_card,
            text="Les détails de la permanence et les notes de fin de créneau s'afficheront ici.",
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text_muted"],
            wraplength=330,
            justify="left",
            anchor="w",
        )
        self.lbl_detail_body.grid(row=1, column=0, padx=10, pady=(0, 6), sticky="ew")

        self.btn_delete_perm = ctk.CTkButton(
            self.detail_card,
            text="Supprimer cette permanence (Admin)",
            height=28,
            corner_radius=8,
            fg_color="#7F1D1D",
            hover_color="#991B1B",
            command=self.delete_selected_permanence,
        )
        self.btn_delete_perm.grid(row=2, column=0, padx=10, pady=(0, 8), sticky="e")
        self.btn_delete_perm.grid_remove()

    def _on_mode_change(self, mode: str):
        self.agenda_mode = mode
        self.refresh_agenda_grid()

    def go_today(self):
        today = datetime.now().date()
        self.current_date = today
        self.week_start = today - timedelta(days=today.weekday())
        self.refresh_agenda_grid()

    def shift_period(self, delta: int):
        if self.agenda_mode == "Semaine":
            self.week_start += timedelta(days=7 * delta)
            self.current_date = self.week_start
        else:
            self.current_date += timedelta(days=delta)
            self.week_start = self.current_date - timedelta(
                days=self.current_date.weekday()
            )
        self.refresh_agenda_grid()

    def _toggle_perm_tx_fields(self):
        state = "normal" if self.perm_tx_enabled.get() == 1 else "disabled"
        self.perm_tx_type.configure(state=state)
        self.perm_tx_cat.configure(state=state)
        self.perm_tx_libelle.configure(state=state)
        self.perm_tx_montant.configure(state=state)

    def _on_perm_tx_type_change(self, selected_type: str):
        cats = (
            self.CATEGORIES_RECETTES
            if selected_type == "Recette"
            else self.CATEGORIES_DEPENSES
        )
        self.perm_tx_cat.configure(values=cats)
        self.perm_tx_cat.set(cats[0])

    def _parse_optional_amount(self, raw: str, label: str) -> float | None:
        cleaned = (
            raw.replace("€", "")
            .replace("\u00a0", "")
            .replace("\u202f", "")
            .replace(" ", "")
            .replace(",", ".")
            .strip()
        )
        if not cleaned:
            return None
        try:
            val = float(cleaned)
            if val < 0:
                raise ValueError
            return val
        except ValueError:
            raise ValueError(f"Montant invalide pour {label} (ex. 120.50).")

    @staticmethod
    def _parse_creneau_hours(creneau: str) -> tuple[float, float] | None:
        parts = [p.strip() for p in creneau.split("-")]
        if len(parts) != 2:
            return None
        try:
            t1 = datetime.strptime(parts[0], "%H:%M")
            t2 = datetime.strptime(parts[1], "%H:%M")
        except ValueError:
            return None
        start_h = t1.hour + t1.minute / 60.0
        end_h = t2.hour + t2.minute / 60.0
        if end_h <= start_h:
            return None
        return start_h, end_h

    def add_permanence(self):
        benevole = self.perm_benevole.get().strip()
        date_str = self.perm_date.get().strip()
        h_deb = self.perm_heure_debut.get().strip()
        h_fin = self.perm_heure_fin.get().strip()
        type_creneau = self.perm_type.get().strip()
        notes = self.perm_notes.get("1.0", "end").strip()

        if not benevole:
            messagebox.showwarning(
                "Champ requis",
                "Indiquez le nom de la personne qui a tenu la permanence.",
            )
            return

        try:
            datetime.strptime(date_str, "%Y-%m-%d")
        except ValueError:
            messagebox.showerror("Date invalide", "Utilisez le format AAAA-MM-JJ.")
            return

        if not HEURE_REGEX.match(h_deb) or not HEURE_REGEX.match(h_fin):
            messagebox.showerror(
                "Horaire invalide", "Utilisez le format HH:MM (ex. 14:00 et 18:00)."
            )
            return

        creneau = f"{h_deb}-{h_fin}"
        if not self._parse_creneau_hours(creneau):
            messagebox.showerror(
                "Créneau invalide",
                "L'heure de fin doit être supérieure à l'heure de début.",
            )
            return

        try:
            caisse_val = self._parse_optional_amount(
                self.perm_caisse.get(), "la caisse constatée"
            )
        except ValueError as exc:
            messagebox.showerror("Montant invalide", str(exc))
            return

        tx_type = None
        tx_cat = None
        tx_libelle = None
        tx_montant = None

        if self.perm_tx_enabled.get() == 1:
            tx_type = self.perm_tx_type.get()
            tx_cat = self.perm_tx_cat.get().strip()
            tx_libelle = self.perm_tx_libelle.get().strip() or (
                f"Permanence {creneau} ({benevole})"
            )
            try:
                tx_montant = self._parse_optional_amount(
                    self.perm_tx_montant.get(), "l'opération comptable"
                )
            except ValueError as exc:
                messagebox.showerror("Montant invalide", str(exc))
                return

            if tx_montant is None or tx_montant <= 0:
                messagebox.showwarning(
                    "Montant requis",
                    "Entrez un montant supérieur à 0 € ou décochez l'opération comptable.",
                )
                return

        try:
            self.db.add_permanence(
                date=date_str,
                creneau=creneau,
                benevole=benevole,
                type_creneau=type_creneau,
                montant_caisse=caisse_val,
                notes=notes,
                tx_type=tx_type,
                tx_categorie=tx_cat,
                tx_libelle=tx_libelle,
                tx_montant=tx_montant,
            )
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        self.perm_caisse.delete(0, "end")
        self.perm_notes.delete("1.0", "end")
        self.perm_tx_libelle.delete(0, "end")
        self.perm_tx_montant.delete(0, "end")
        self.perm_tx_enabled.deselect()
        self._toggle_perm_tx_fields()

        added_date = datetime.strptime(date_str, "%Y-%m-%d").date()
        self.current_date = added_date
        self.week_start = added_date - timedelta(days=added_date.weekday())

        self.refresh_all()

    def _select_permanence(self, row: dict):
        self.selected_perm_id = row["id"]
        caisse_txt = (
            f"{float(row['montant_caisse']):,.2f} €".replace(",", " ")
            if row.get("montant_caisse") is not None
            else "Non renseignée"
        )
        self.lbl_detail_title.configure(
            text=f"{row['benevole']} • {row['date']} ({row['creneau']})"
        )
        self.lbl_detail_body.configure(
            text=(
                f"Type : {row['type_creneau']}\n"
                f"Caisse : {caisse_txt}\n"
                f"Bilan : {row.get('notes') or 'Aucune note.'}"
            )
        )
        if self.is_admin:
            self.btn_delete_perm.grid()
        else:
            self.btn_delete_perm.grid_remove()

    def delete_selected_permanence(self):
        if not self.is_admin:
            messagebox.showwarning("Accès refusé", "Réservé aux administrateurs.")
            return
        if self.selected_perm_id is None:
            return
        try:
            self.db.delete_permanence(self.selected_perm_id)
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return
        self.selected_perm_id = None
        self.lbl_detail_title.configure(text="Cliquez sur un créneau dans l'agenda")
        self.lbl_detail_body.configure(
            text="Les détails de la permanence et les notes de fin de créneau s'afficheront ici."
        )
        self.btn_delete_perm.grid_remove()
        self.refresh_agenda_grid()

    def _refresh_benevole_filter(self):
        try:
            benevoles = self.db.get_benevoles()
        except SupabaseError:
            benevoles = []
        current = self.perm_filter_personne.get()
        values = ["Tous"] + benevoles
        self.perm_filter_personne.configure(values=values)
        self.perm_filter_personne.set(current if current in values else "Tous")

    def refresh_agenda_grid(self):
        self._refresh_benevole_filter()

        for widget in self.days_header_frame.winfo_children():
            widget.destroy()

        if self.agenda_mode == "Semaine":
            days = [self.week_start + timedelta(days=i) for i in range(7)]
            start_str = days[0].strftime("%Y-%m-%d")
            end_str = days[-1].strftime("%Y-%m-%d")
            self.lbl_period_title.configure(
                text=f"Semaine du {days[0].strftime('%d/%m/%Y')} au {days[-1].strftime('%d/%m/%Y')}"
            )
        else:
            days = [self.current_date]
            start_str = days[0].strftime("%Y-%m-%d")
            end_str = start_str
            jour_nom = JOURS_FR[days[0].weekday()]
            self.lbl_period_title.configure(
                text=f"{jour_nom} {days[0].strftime('%d/%m/%Y')}"
            )

        num_cols = len(days)
        hour_col_w = 62
        self.days_header_frame.grid_columnconfigure(0, minsize=hour_col_w)
        for idx in range(num_cols):
            self.days_header_frame.grid_columnconfigure(idx + 1, weight=1, uniform="daycol")

        ctk.CTkLabel(
            self.days_header_frame,
            text="Heure",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=PALETTE["text_muted"],
        ).grid(row=0, column=0, padx=2, pady=4)

        today = datetime.now().date()
        for idx, d in enumerate(days):
            is_today = d == today
            badge = ctk.CTkFrame(
                self.days_header_frame,
                fg_color=PALETTE["accent"] if is_today else PALETTE["bg_soft"],
                corner_radius=8,
            )
            badge.grid(row=0, column=idx + 1, padx=3, pady=2, sticky="ew")
            txt_color = "#FFFFFF" if is_today else PALETTE["text"]
            ctk.CTkLabel(
                badge,
                text=f"{JOURS_FR[d.weekday()]} {d.strftime('%d/%m')}",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=txt_color,
            ).pack(pady=4)

        self.cal_canvas.delete("all")
        is_dark = ctk.get_appearance_mode() == "Dark"
        bg_canvas = PALETTE["bg_input"] if is_dark else "#FFFFFF"
        line_color = PALETTE["border"] if is_dark else "#E0E0E0"
        hour_text_color = PALETTE["text_muted"] if is_dark else "#616161"

        self.cal_canvas.configure(bg=bg_canvas)
        canvas_w = max(self.cal_canvas.winfo_width(), 500)
        total_hours = self.HEURE_FIN - self.HEURE_DEBUT
        total_h = total_hours * self.HAUTEUR_HEURE + 20
        self.cal_canvas.configure(scrollregion=(0, 0, canvas_w, total_h))

        usable_w = max(canvas_w - hour_col_w - 8, 200)
        col_w = usable_w / num_cols

        for h in range(self.HEURE_DEBUT, self.HEURE_FIN + 1):
            y = 10 + (h - self.HEURE_DEBUT) * self.HAUTEUR_HEURE
            self.cal_canvas.create_text(
                hour_col_w - 10,
                y,
                text=f"{h:02d}:00",
                fill=hour_text_color,
                font=("Segoe UI", 10),
                anchor="e",
            )
            self.cal_canvas.create_line(
                hour_col_w, y, hour_col_w + usable_w, y, fill=line_color
            )

        for idx in range(num_cols + 1):
            x = hour_col_w + idx * col_w
            self.cal_canvas.create_line(
                x, 10, x, 10 + total_hours * self.HAUTEUR_HEURE, fill=line_color
            )

        try:
            rows = self.db.get_permanences_between(
                start_str, end_str, self.perm_filter_personne.get()
            )
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        date_to_idx = {d.strftime("%Y-%m-%d"): i for i, d in enumerate(days)}

        for row in rows:
            d_idx = date_to_idx.get(str(row["date"])[:10])
            if d_idx is None:
                continue
            parsed = self._parse_creneau_hours(row["creneau"])
            if not parsed:
                continue
            start_h, end_h = parsed
            clamped_start = max(start_h, float(self.HEURE_DEBUT))
            clamped_end = min(end_h, float(self.HEURE_FIN))
            if clamped_end <= clamped_start:
                continue

            x0 = hour_col_w + d_idx * col_w + 3
            x1 = hour_col_w + (d_idx + 1) * col_w - 3
            y0 = 10 + (clamped_start - self.HEURE_DEBUT) * self.HAUTEUR_HEURE + 1
            y1 = 10 + (clamped_end - self.HEURE_DEBUT) * self.HAUTEUR_HEURE - 1

            light_bg, dark_bg, border_col = COULEURS_TYPES.get(
                row["type_creneau"], ("#DBEAFE", "#172554", "#3B82F6")
            )
            fill_col = dark_bg if is_dark else light_bg
            text_col = "#FFFFFF" if is_dark else "#111111"

            tag = f"perm_{row['id']}"
            self.cal_canvas.create_rectangle(
                x0, y0, x1, y1, fill=fill_col, outline=border_col, width=2, tags=tag
            )
            self.cal_canvas.create_rectangle(
                x0, y0, x0 + 5, y1, fill=border_col, outline="", tags=tag
            )

            label_lines = [
                f"{row['creneau']} • {row['benevole']}",
                row["type_creneau"],
            ]
            if row.get("montant_caisse") is not None:
                label_lines.append(
                    f"Caisse : {float(row['montant_caisse']):,.2f} €".replace(",", " ")
                )
            if row.get("notes"):
                label_lines.append(row["notes"])

            self.cal_canvas.create_text(
                x0 + 10,
                y0 + 6,
                text="\n".join(label_lines),
                fill=text_col,
                font=("Segoe UI", 10, "bold"),
                anchor="nw",
                width=max(int(col_w - 18), 60),
                tags=tag,
            )

            self.cal_canvas.tag_bind(
                tag, "<Button-1>", lambda _e, r=row: self._select_permanence(r)
            )

    def export_permanences_csv(self):
        if not self.is_admin:
            messagebox.showwarning("Accès refusé", "Réservé aux administrateurs.")
            return

        filepath = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("Fichiers CSV", "*.csv")],
            initialfile=f"permanences_cafe_{datetime.now().strftime('%Y%m%d')}.csv",
        )
        if not filepath:
            return

        try:
            rows = self.db.get_all_permanences()
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        with open(filepath, mode="w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f, delimiter=";")
            writer.writerow(
                [
                    "ID",
                    "Date",
                    "Créneau",
                    "Personne",
                    "Type de créneau",
                    "Caisse constatée (€)",
                    "Notes / Bilan",
                ]
            )
            for r in rows:
                writer.writerow(
                    [
                        r["id"],
                        r["date"],
                        r["creneau"],
                        r["benevole"],
                        r["type_creneau"],
                        r["montant_caisse"]
                        if r.get("montant_caisse") is not None
                        else "",
                        r.get("notes") or "",
                    ]
                )
        messagebox.showinfo("Export réussi", f"Export enregistré :\n{filepath}")

    # -------------------- VUE COMPTABILITÉ --------------------

    def _build_compta_view(self):
        kpi_row = ctk.CTkFrame(self.compta_frame, fg_color="transparent")
        kpi_row.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        kpi_row.grid_columnconfigure((0, 1, 2), weight=1, uniform="kpi")

        self.card_recettes, self.lbl_recettes = self._create_kpi_card(
            kpi_row, 0, "Recettes totales", "0,00 €", PALETTE["success"]
        )
        self.card_depenses, self.lbl_depenses = self._create_kpi_card(
            kpi_row, 1, "Dépenses totales", "0,00 €", PALETTE["danger"]
        )
        self.card_solde, self.lbl_solde = self._create_kpi_card(
            kpi_row, 2, "Solde net", "0,00 €", "#60A5FA"
        )

        form_card = ctk.CTkFrame(
            self.compta_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        form_card.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        form_card.grid_columnconfigure((0, 1, 2, 3, 4), weight=1)

        ctk.CTkLabel(
            form_card,
            text="Nouvelle opération",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, columnspan=5, padx=14, pady=(10, 6), sticky="w")

        today_str = datetime.now().strftime("%Y-%m-%d")

        self.tx_date = ctk.CTkEntry(
            form_card,
            placeholder_text="AAAA-MM-JJ",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.tx_date.insert(0, today_str)
        self.tx_date.grid(row=1, column=0, padx=(14, 6), pady=8, sticky="ew")

        self.tx_type = ctk.CTkSegmentedButton(
            form_card,
            values=["Recette", "Dépense"],
            selected_color=PALETTE["accent"],
            selected_hover_color=PALETTE["accent_hover"],
            unselected_color=PALETTE["bg_soft"],
            unselected_hover_color=PALETTE["bg_card_hover"],
            command=self._on_tx_type_change,
        )
        self.tx_type.set("Recette")
        self.tx_type.grid(row=1, column=1, padx=6, pady=8, sticky="ew")

        self.tx_categorie = ctk.CTkComboBox(
            form_card,
            values=self.CATEGORIES_RECETTES,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.tx_categorie.set(self.CATEGORIES_RECETTES[0])
        self.tx_categorie.grid(row=1, column=2, padx=6, pady=8, sticky="ew")

        self.tx_libelle = ctk.CTkEntry(
            form_card,
            placeholder_text="Libellé / Description",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.tx_libelle.grid(row=1, column=3, padx=6, pady=8, sticky="ew")

        self.tx_montant = ctk.CTkEntry(
            form_card,
            placeholder_text="Montant (€)",
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
        )
        self.tx_montant.grid(row=1, column=4, padx=(6, 14), pady=8, sticky="ew")

        btn_add_tx = ctk.CTkButton(
            form_card,
            text="+ Enregistrer",
            corner_radius=9,
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            command=self.add_transaction,
        )
        btn_add_tx.grid(row=2, column=4, padx=(6, 14), pady=(0, 12), sticky="e")

        list_card = ctk.CTkFrame(
            self.compta_frame,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        list_card.grid(row=2, column=0, sticky="nsew")
        list_card.grid_columnconfigure(0, weight=1)
        list_card.grid_rowconfigure(1, weight=1)

        header_row = ctk.CTkFrame(list_card, fg_color="transparent")
        header_row.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 6))
        header_row.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header_row,
            text="Historique des opérations",
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, sticky="w")

        self.tx_filter = ctk.CTkSegmentedButton(
            header_row,
            values=["Toutes", "Recette", "Dépense"],
            selected_color=PALETTE["accent"],
            selected_hover_color=PALETTE["accent_hover"],
            unselected_color=PALETTE["bg_soft"],
            unselected_hover_color=PALETTE["bg_card_hover"],
            command=lambda _: self.refresh_transactions(),
        )
        self.tx_filter.set("Toutes")
        self.tx_filter.grid(row=0, column=1, sticky="e")

        self.tx_scroll = ctk.CTkScrollableFrame(list_card, fg_color="transparent")
        self.tx_scroll.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        self.tx_scroll.grid_columnconfigure(0, weight=1)

    def _create_kpi_card(
        self, parent, col: int, title: str, value: str, accent_color: str
    ):
        card = ctk.CTkFrame(
            parent,
            fg_color=PALETTE["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=PALETTE["border"],
        )
        pad_x = (0, 6) if col == 0 else ((6, 6) if col == 1 else (6, 0))
        card.grid(row=0, column=col, padx=pad_x, sticky="ew")

        lbl_title = ctk.CTkLabel(
            card,
            text=title,
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text_muted"],
        )
        lbl_title.pack(anchor="w", padx=16, pady=(12, 2))

        lbl_val = ctk.CTkLabel(
            card,
            text=value,
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=accent_color,
        )
        lbl_val.pack(anchor="w", padx=16, pady=(0, 12))
        return card, lbl_val

    def _on_tx_type_change(self, selected_type: str):
        cats = (
            self.CATEGORIES_RECETTES
            if selected_type == "Recette"
            else self.CATEGORIES_DEPENSES
        )
        self.tx_categorie.configure(values=cats)
        self.tx_categorie.set(cats[0])

    def add_transaction(self):
        date_str = self.tx_date.get().strip()
        tx_type = self.tx_type.get()
        categorie = self.tx_categorie.get().strip()
        libelle = self.tx_libelle.get().strip()
        montant_raw = self.tx_montant.get().strip()

        try:
            datetime.strptime(date_str, "%Y-%m-%d")
        except ValueError:
            messagebox.showerror("Date invalide", "Utilisez le format AAAA-MM-JJ.")
            return

        if not libelle:
            messagebox.showwarning("Champ requis", "Indiquez un libellé.")
            return

        try:
            montant = self._parse_optional_amount(montant_raw, "l'opération")
            if montant is None or montant <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror(
                "Montant invalide", "Entrez un montant positif (ex. 45.50)."
            )
            return

        try:
            self.db.add_transaction(
                date_str,
                tx_type,
                categorie,
                libelle,
                montant,
                created_by=self.current_user["username"],
            )
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        self.tx_libelle.delete(0, "end")
        self.tx_montant.delete(0, "end")
        self.refresh_transactions()

    def delete_transaction(self, tx_id: int):
        if not self.is_admin:
            messagebox.showwarning(
                "Accès refusé",
                "Seul un administrateur peut supprimer une opération comptable.",
            )
            return
        try:
            self.db.delete_transaction(tx_id)
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return
        self.refresh_transactions()

    def refresh_transactions(self):
        try:
            recettes, depenses, solde = self.db.get_summary()
            rows = self.db.get_transactions(self.tx_filter.get())
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        self.lbl_recettes.configure(text=f"{recettes:,.2f} €".replace(",", " "))
        self.lbl_depenses.configure(text=f"{depenses:,.2f} €".replace(",", " "))
        solde_color = PALETTE["success"] if solde >= 0 else PALETTE["danger"]
        self.lbl_solde.configure(
            text=f"{solde:,.2f} €".replace(",", " "), text_color=solde_color
        )

        for widget in self.tx_scroll.winfo_children():
            widget.destroy()

        if not rows:
            ctk.CTkLabel(
                self.tx_scroll,
                text="Aucune opération enregistrée pour ce filtre.",
                text_color=PALETTE["text_muted"],
            ).pack(pady=24)
            return

        for row in rows:
            item = ctk.CTkFrame(
                self.tx_scroll,
                fg_color=PALETTE["bg_soft"],
                corner_radius=10,
                border_width=1,
                border_color=PALETTE["border"],
            )
            item.pack(fill="x", pady=4, padx=4)
            item.grid_columnconfigure(2, weight=1)

            signe = "+" if row["type"] == "Recette" else "-"
            montant_color = (
                PALETTE["success"] if row["type"] == "Recette" else PALETTE["danger"]
            )

            ctk.CTkLabel(
                item,
                text=str(row["date"])[:10],
                font=ctk.CTkFont(size=12),
                width=95,
                anchor="w",
            ).grid(row=0, column=0, padx=(10, 6), pady=8)

            ctk.CTkLabel(
                item,
                text=row["categorie"],
                font=ctk.CTkFont(size=12, weight="bold"),
                width=200,
                anchor="w",
            ).grid(row=0, column=1, padx=6, pady=8)

            libelle_display = row["libelle"]
            if row.get("permanence_id"):
                libelle_display += f"  [Perm. #{row['permanence_id']}]"

            ctk.CTkLabel(
                item,
                text=libelle_display,
                font=ctk.CTkFont(size=13),
                anchor="w",
            ).grid(row=0, column=2, padx=6, pady=8, sticky="ew")

            ctk.CTkLabel(
                item,
                text=f"{signe}{float(row['montant']):,.2f} €".replace(",", " "),
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=montant_color,
                width=110,
                anchor="e",
            ).grid(row=0, column=3, padx=6, pady=8)

            if self.is_admin:
                ctk.CTkButton(
                    item,
                    text="Suppr.",
                    width=65,
                    height=26,
                    corner_radius=7,
                    fg_color="#7F1D1D",
                    hover_color="#991B1B",
                    command=lambda tid=row["id"]: self.delete_transaction(tid),
                ).grid(row=0, column=4, padx=(6, 10), pady=8)

    def export_transactions_csv(self):
        if not self.is_admin:
            messagebox.showwarning("Accès refusé", "Réservé aux administrateurs.")
            return

        filepath = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("Fichiers CSV", "*.csv")],
            initialfile=f"comptabilite_cafe_{datetime.now().strftime('%Y%m%d')}.csv",
        )
        if not filepath:
            return

        try:
            rows = self.db.get_transactions("Toutes")
        except SupabaseError as exc:
            messagebox.showerror("Erreur Supabase", str(exc))
            return

        with open(filepath, mode="w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f, delimiter=";")
            writer.writerow(
                [
                    "ID",
                    "Date",
                    "Type",
                    "Catégorie",
                    "Libellé",
                    "Montant (€)",
                    "Permanence ID",
                ]
            )
            for r in rows:
                writer.writerow(
                    [
                        r["id"],
                        r["date"],
                        r["type"],
                        r["categorie"],
                        r["libelle"],
                        r["montant"],
                        r.get("permanence_id") or "",
                    ]
                )
        messagebox.showinfo("Export réussi", f"Export enregistré :\n{filepath}")

    def refresh_all(self):
        self.refresh_commandes_dashboard()
        self.refresh_transactions()
        self.refresh_agenda_grid()
        self.refresh_stocks()
        if self.is_admin:
            self.refresh_users()


# -------------------- VÉRIFICATION DE VERSION BLOQUANTE (SUPABASE) --------------------


def _parse_version(ver: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", str(ver or "0"))
    return tuple(int(n) for n in nums) if nums else (0,)


def _download_and_replace_self(download_url: str) -> bool:
    """Télécharge le nouveau script, sauvegarde une copie .bak et remplace le fichier local."""
    target_file = Path(__file__).resolve()
    backup_file = target_file.with_suffix(".py.bak")
    tmp_file = target_file.with_suffix(".py.tmp")

    req = request.Request(
        download_url,
        headers={"User-Agent": f"CharlesCRM/{APP_VERSION}"},
    )
    with request.urlopen(req, timeout=20) as resp:
        new_code = resp.read()

    if len(new_code) < 500 or b"CafeCRMApp" not in new_code:
        raise RuntimeError(
            "Le fichier téléchargé ne semble pas être un script valide."
        )

    tmp_file.write_bytes(new_code)
    if target_file.exists():
        backup_file.write_bytes(target_file.read_bytes())
    tmp_file.replace(target_file)
    return True


def enforce_mandatory_update(db: SupabaseDatabase) -> bool:
    """Bloque le démarrage si APP_VERSION < min_version dans Supabase."""
    try:
        cfg = db.get_app_version_config()
    except SupabaseError:
        return True

    if not cfg:
        return True

    min_ver = (cfg.get("min_version") or "0.0.0").strip()
    latest_ver = (cfg.get("latest_version") or min_ver).strip()
    download_url = (cfg.get("download_url") or "").strip()
    custom_msg = (cfg.get("update_message") or "").strip()

    if _parse_version(APP_VERSION) >= _parse_version(min_ver):
        return True

    update_succeeded = False

    win = ctk.CTk()
    win.title("Mise à jour obligatoire — Le Charles")
    win.geometry("480x270")
    win.configure(fg_color=PALETTE["bg_app"])
    win.resizable(False, False)
    win.grid_columnconfigure(0, weight=1)

    card = ctk.CTkFrame(
        win,
        fg_color=PALETTE["bg_card"],
        border_width=1,
        border_color=PALETTE["border"],
        corner_radius=14,
    )
    card.grid(row=0, column=0, padx=20, pady=20, sticky="nsew")
    card.grid_columnconfigure(0, weight=1)

    ctk.CTkLabel(
        card,
        text="⚠️ Mise à jour obligatoire",
        font=ctk.CTkFont(size=18, weight="bold"),
        text_color=PALETTE["warning"],
    ).grid(row=0, column=0, padx=18, pady=(18, 6))

    body_txt = (
        f"{custom_msg}\n\n"
        f"Version installée : {APP_VERSION}  •  Version requise : {min_ver} (dernière : {latest_ver})"
    )
    ctk.CTkLabel(
        card,
        text=body_txt,
        font=ctk.CTkFont(size=12),
        text_color=PALETTE["text"],
        wraplength=410,
        justify="center",
    ).grid(row=1, column=0, padx=18, pady=8)

    lbl_status = ctk.CTkLabel(
        card,
        text="",
        font=ctk.CTkFont(size=11),
        text_color="#60A5FA",
    )
    lbl_status.grid(row=2, column=0, padx=18, pady=(0, 4))

    btn_row = ctk.CTkFrame(card, fg_color="transparent")
    btn_row.grid(row=3, column=0, padx=18, pady=(6, 18))

    def run_update():
        nonlocal update_succeeded
        if not download_url:
            messagebox.showinfo(
                "Mise à jour manuelle",
                "Aucune URL de téléchargement automatique n'est configurée.\nDemandez la nouvelle version à l'administrateur.",
                parent=win,
            )
            return
        lbl_status.configure(text="Téléchargement de la mise à jour en cours...")
        win.update_idletasks()
        try:
            _download_and_replace_self(download_url)
            update_succeeded = True
            messagebox.showinfo(
                "Mise à jour terminée",
                f"L'application a été mise à jour vers la version {latest_ver}.\nElle va redémarrer.",
                parent=win,
            )
            win.destroy()
        except Exception as exc:
            lbl_status.configure(text="")
            messagebox.showerror(
                "Échec de la mise à jour",
                f"Impossible de télécharger la mise à jour :\n{exc}",
                parent=win,
            )

    ctk.CTkButton(
        btn_row,
        text="⬇ Mettre à jour maintenant",
        height=36,
        corner_radius=9,
        fg_color=PALETTE["accent"],
        hover_color=PALETTE["accent_hover"],
        font=ctk.CTkFont(size=12, weight="bold"),
        command=run_update,
    ).grid(row=0, column=0, padx=6)

    ctk.CTkButton(
        btn_row,
        text="Quitter",
        height=36,
        corner_radius=9,
        fg_color="#7F1D1D",
        hover_color="#991B1B",
        command=win.destroy,
    ).grid(row=0, column=1, padx=6)

    win.mainloop()

    if update_succeeded:
        import subprocess

        subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), *sys.argv[1:]],
            cwd=str(Path(__file__).resolve().parent),
        )
    return False


def main():
    try:
        db = SupabaseDatabase()
    except SupabaseError as exc:
        root = ctk.CTk()
        root.withdraw()
        messagebox.showerror("Configuration Supabase manquante", str(exc))
        root.destroy()
        return

    if not enforce_mandatory_update(db):
        return

    while True:
        login = LoginWindow(db)
        login.mainloop()
        user = login.authenticated_user
        if not user:
            break

        app = CafeCRMApp(db, user)
        app.mainloop()
        if not app.logout_requested:
            break


if __name__ == "__main__":
    main()