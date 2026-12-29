import tkinter as tk
from tkinter import font as tkfont
from tkinter import messagebox, ttk
from typing import Any

try:
    import segno
except ImportError:
    segno = None  # type: ignore[assignment]

from backend_service import HTTP_PORT, RemoteControllerService, WS_PORT

# Paleta "ECO" — Hardware Táctil Oscuro Azulado
BG_CHASSIS = "#0D1117"
BG_RECESSED = "#070A0F"
BG_SURFACE = "#131922"
BG_KEYCAP = "#19212D"
BG_KEYCAP_MOD = "#202A38"
BORDER_RIM = "#283446"
BORDER_HIGHLIGHT = "#36465E"

TEXT_PRIMARY = "#F1F5F9"
TEXT_SECONDARY = "#94A3B8"
TEXT_MUTED = "#64748B"

BRAND_BLUE = "#2563EB"
BRAND_BLUE_HOVER = "#3B82F6"
BRAND_BLUE_LIGHT = "#60A5FA"
BRAND_BLUE_DARK = "#1E3A8A"
CYAN_ACCENT = "#38BDF8"
DANGER_RED = "#EF4444"
OK_GREEN = "#10B981"

MODE_STYLES: dict[str, tuple[str, str]] = {
    "mouse": ("MOUSE", "#3B82F6"),
    "nav": ("NAV", "#06B6D4"),
    "keyboard": ("TECLADO", "#818CF8"),
    "cinema": ("CINE", "#A78BFA"),
}


def _resolve_font_family(root: tk.Tk, candidates: list[str], fallback: str) -> str:
    available = set(tkfont.families(root))
    for fam in candidates:
        if fam in available:
            return fam
    return fallback


def _format_duration_short(seconds: int) -> str:
    if seconds >= 3600:
        h = seconds // 3600
        m = (seconds % 3600) // 60
        return f"{h}h {m:02d}m"
    return f"{max(1, seconds // 60)}m"


class EcoDesktopApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("ECO — Control Táctil LAN")
        self.root.geometry("510x640")
        self.root.minsize(470, 570)
        self.root.configure(bg=BG_CHASSIS)

        self.ui_font = _resolve_font_family(root, ["Space Grotesk", "Segoe UI"], "TkDefaultFont")
        self.mono_font = _resolve_font_family(root, ["JetBrains Mono", "Consolas"], "TkFixedFont")

        self.service = RemoteControllerService(on_state_change=self._schedule_refresh)

        self.pin_var = tk.StringVar(value="------")
        self.ip_var = tk.StringVar(value="—")
        self.ports_var = tk.StringVar(value=f"HTTP {HTTP_PORT}  |  WS {WS_PORT}")
        self.url_var = tk.StringVar(value="Servidor detenido")
        self.mdns_var = tk.StringVar(value="mDNS inactivo")
        self.service_status_var = tk.StringVar(value="DETENIDO")
        self.user_var = tk.StringVar(value="Sin sesión activa")
        self.mode_var = tk.StringVar(value="—")
        self.profiles_count_var = tk.StringVar(value="0")
        self.error_var = tk.StringVar(value="")

        self._last_profiles_fingerprint: str = ""
        self._last_qr_url: str = ""

        self._configure_styles()
        self._build_ui()
        self._refresh_ui(force_profiles=True)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure("Chassis.TFrame", background=BG_CHASSIS)
        style.configure("Surface.TFrame", background=BG_SURFACE)
        style.configure("Recessed.TFrame", background=BG_RECESSED)

        style.configure(
            "Muted.TLabel",
            background=BG_SURFACE,
            foreground=TEXT_MUTED,
            font=(self.mono_font, 8),
        )
        style.configure(
            "MonoVal.TLabel",
            background=BG_SURFACE,
            foreground=TEXT_PRIMARY,
            font=(self.mono_font, 9, "bold"),
        )
        style.configure(
            "Pin.TLabel",
            background=BG_RECESSED,
            foreground=BRAND_BLUE_LIGHT,
            font=(self.mono_font, 19, "bold"),
            padding=(10, 2),
        )

        style.configure(
            "PrimaryKey.TButton",
            background=BRAND_BLUE,
            foreground="#F8FAFC",
            bordercolor=BRAND_BLUE_DARK,
            lightcolor=BRAND_BLUE_HOVER,
            darkcolor=BRAND_BLUE_DARK,
            relief="solid",
            borderwidth=1,
            font=(self.mono_font, 9, "bold"),
            padding=(10, 7),
        )
        style.map(
            "PrimaryKey.TButton",
            background=[("active", BRAND_BLUE_HOVER), ("disabled", BG_KEYCAP)],
            foreground=[("disabled", TEXT_MUTED)],
            bordercolor=[("disabled", BORDER_RIM)],
        )

        style.configure(
            "Keycap.TButton",
            background=BG_KEYCAP,
            foreground=TEXT_PRIMARY,
            bordercolor=BORDER_RIM,
            lightcolor=BORDER_HIGHLIGHT,
            darkcolor=BG_RECESSED,
            relief="solid",
            borderwidth=1,
            font=(self.mono_font, 9, "bold"),
            padding=(10, 7),
        )
        style.map(
            "Keycap.TButton",
            background=[("active", BG_KEYCAP_MOD), ("disabled", BG_RECESSED)],
            foreground=[("disabled", TEXT_MUTED)],
            bordercolor=[("active", BRAND_BLUE_LIGHT), ("disabled", BORDER_RIM)],
        )

        style.configure(
            "DangerKey.TButton",
            background=BG_KEYCAP,
            foreground=DANGER_RED,
            bordercolor=DANGER_RED,
            lightcolor=BORDER_HIGHLIGHT,
            darkcolor=BG_RECESSED,
            relief="solid",
            borderwidth=1,
            font=(self.mono_font, 9, "bold"),
            padding=(10, 7),
        )
        style.map(
            "DangerKey.TButton",
            background=[("active", "#2A1517"), ("disabled", BG_RECESSED)],
            foreground=[("disabled", TEXT_MUTED)],
            bordercolor=[("disabled", BORDER_RIM)],
        )

        style.configure(
            "MiniKey.TButton",
            background=BG_KEYCAP_MOD,
            foreground=TEXT_PRIMARY,
            bordercolor=BORDER_RIM,
            lightcolor=BORDER_HIGHLIGHT,
            darkcolor=BG_RECESSED,
            relief="solid",
            borderwidth=1,
            font=(self.mono_font, 8, "bold"),
            padding=(7, 3),
        )
        style.map(
            "MiniKey.TButton",
            background=[("active", BG_KEYCAP), ("disabled", BG_RECESSED)],
            foreground=[("disabled", TEXT_MUTED)],
            bordercolor=[("active", BRAND_BLUE_LIGHT), ("disabled", BORDER_RIM)],
        )

        style.configure(
            "MiniDanger.TButton",
            background=BG_KEYCAP_MOD,
            foreground=DANGER_RED,
            bordercolor=BORDER_RIM,
            lightcolor=BORDER_HIGHLIGHT,
            darkcolor=BG_RECESSED,
            relief="solid",
            borderwidth=1,
            font=(self.mono_font, 8, "bold"),
            padding=(6, 2),
        )
        style.map(
            "MiniDanger.TButton",
            background=[("active", "#2A1517")],
            bordercolor=[("active", DANGER_RED)],
        )

    def _draw_brand_logo(self, canvas: tk.Canvas) -> None:
        x1, y1, x2, y2, r = 2, 2, 28, 28, 6
        d = r * 2

        canvas.create_arc(x1, y2 - d + 2, x1 + d, y2 + 2, start=180, extent=90, fill=BG_RECESSED, outline=BG_RECESSED)
        canvas.create_arc(x2 - d, y2 - d + 2, x2, y2 + 2, start=270, extent=90, fill=BG_RECESSED, outline=BG_RECESSED)
        canvas.create_rectangle(x1 + r, y2 - r + 2, x2 - r, y2 + 2, fill=BG_RECESSED, outline=BG_RECESSED)

        canvas.create_arc(x1, y1, x1 + d, y1 + d, start=90, extent=90, fill=BG_KEYCAP, outline=BG_KEYCAP)
        canvas.create_arc(x2 - d, y1, x2, y1 + d, start=0, extent=90, fill=BG_KEYCAP, outline=BG_KEYCAP)
        canvas.create_arc(x2 - d, y2 - d, x2, y2, start=270, extent=90, fill=BG_KEYCAP, outline=BG_KEYCAP)
        canvas.create_arc(x1, y2 - d, x1 + d, y2, start=180, extent=90, fill=BG_KEYCAP, outline=BG_KEYCAP)
        canvas.create_rectangle(x1 + r, y1, x2 - r, y2, fill=BG_KEYCAP, outline=BG_KEYCAP)
        canvas.create_rectangle(x1, y1 + r, x2, y2 - r, fill=BG_KEYCAP, outline=BG_KEYCAP)

        canvas.create_arc(x1, y1, x1 + d, y1 + d, start=90, extent=90, style=tk.ARC, outline=BORDER_RIM, width=1.2)
        canvas.create_arc(x2 - d, y1, x2, y1 + d, start=0, extent=90, style=tk.ARC, outline=BORDER_RIM, width=1.2)
        canvas.create_arc(x2 - d, y2 - d, x2, y2, start=270, extent=90, style=tk.ARC, outline=BORDER_RIM, width=1.2)
        canvas.create_arc(x1, y2 - d, x1 + d, y2, start=180, extent=90, style=tk.ARC, outline=BORDER_RIM, width=1.2)
        canvas.create_line(x1 + r, y1, x2 - r, y1, fill=BORDER_RIM, width=1.2)
        canvas.create_line(x1 + r, y2, x2 - r, y2, fill=BORDER_RIM, width=1.2)
        canvas.create_line(x1, y1 + r, x1, y2 - r, fill=BORDER_RIM, width=1.2)
        canvas.create_line(x2, y1 + r, x2, y2 - r, fill=BORDER_RIM, width=1.2)

        # Ondas concéntricas ECO centradas en (15, 15)
        canvas.create_arc(5.5, 5.5, 24.5, 24.5, start=-55, extent=110, style=tk.ARC, outline=BRAND_BLUE_HOVER, width=1.6)
        canvas.create_arc(5.5, 5.5, 24.5, 24.5, start=125, extent=110, style=tk.ARC, outline=BRAND_BLUE_HOVER, width=1.6)
        canvas.create_oval(9.5, 9.5, 20.5, 20.5, outline=CYAN_ACCENT, width=1.5)
        canvas.create_oval(12.8, 12.8, 17.2, 17.2, fill=BRAND_BLUE_LIGHT, outline="")

    def _draw_qr_code(self, url: str) -> None:
        if url == self._last_qr_url:
            return
        self._last_qr_url = url
        self.qr_canvas.delete("all")
        size = 114

        if not url:
            self.qr_canvas.configure(bg=BG_RECESSED)
            self.qr_canvas.create_text(
                size // 2,
                size // 2,
                text="INICIA\nPARA QR",
                fill=TEXT_MUTED,
                font=(self.mono_font, 8, "bold"),
                justify=tk.CENTER,
            )
            return

        if segno is None:
            self.qr_canvas.configure(bg=BG_RECESSED)
            self.qr_canvas.create_text(
                size // 2,
                size // 2,
                text="Instala\nsegno",
                fill=BRAND_BLUE_LIGHT,
                font=(self.mono_font, 8, "bold"),
                justify=tk.CENTER,
            )
            return

        qr = segno.make(url, error="m")
        matrix = qr.matrix
        dim = len(matrix)
        quiet = 2
        total_cells = dim + quiet * 2
        cell = max(2, size // total_cells)
        qr_px = cell * total_cells
        offset = (size - qr_px) // 2

        self.qr_canvas.configure(bg=TEXT_PRIMARY)
        for r_idx, row in enumerate(matrix):
            for c_idx, val in enumerate(row):
                if val:
                    x0 = offset + (c_idx + quiet) * cell
                    y0 = offset + (r_idx + quiet) * cell
                    self.qr_canvas.create_rectangle(
                        x0, y0, x0 + cell, y0 + cell, fill=BG_RECESSED, outline=""
                    )

    def _create_card(self, parent: tk.Widget, title: str, right_var: tk.StringVar | None = None) -> tk.Frame:
        card = tk.Frame(
            parent,
            bg=BG_SURFACE,
            highlightbackground=BORDER_RIM,
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        card.pack(fill=tk.X, pady=(0, 9))

        strip = tk.Frame(card, bg=BG_SURFACE)
        strip.pack(fill=tk.X, pady=(0, 7))

        tk.Label(
            strip,
            text=title,
            bg=BG_SURFACE,
            fg=BRAND_BLUE_LIGHT,
            font=(self.mono_font, 8, "bold"),
        ).pack(side=tk.LEFT)

        if right_var is not None:
            tk.Label(
                strip,
                textvariable=right_var,
                bg=BG_KEYCAP,
                fg=TEXT_SECONDARY,
                font=(self.mono_font, 8, "bold"),
                padx=6,
                pady=1,
            ).pack(side=tk.RIGHT)

        tk.Frame(card, bg=BORDER_RIM, height=1).pack(fill=tk.X, pady=(0, 8))
        return card

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, style="Chassis.TFrame", padding=14)
        outer.pack(fill=tk.BOTH, expand=True)

        # --- CABECERA ---
        header = tk.Frame(outer, bg=BG_CHASSIS)
        header.pack(fill=tk.X, pady=(0, 10))

        logo_canvas = tk.Canvas(header, width=30, height=30, bg=BG_CHASSIS, highlightthickness=0)
        logo_canvas.pack(side=tk.LEFT, padx=(0, 8))
        self._draw_brand_logo(logo_canvas)

        tk.Label(
            header,
            text="ECO",
            bg=BG_CHASSIS,
            fg=TEXT_PRIMARY,
            font=(self.ui_font, 15, "bold"),
        ).pack(side=tk.LEFT)

        tk.Label(
            header,
            text="LAN",
            bg="#0F1F38",
            fg=BRAND_BLUE_LIGHT,
            highlightbackground=BRAND_BLUE_DARK,
            highlightthickness=1,
            font=(self.mono_font, 8, "bold"),
            padx=5,
            pady=1,
        ).pack(side=tk.LEFT, padx=(6, 0))

        status_pill = tk.Frame(
            header,
            bg=BG_SURFACE,
            highlightbackground=BORDER_RIM,
            highlightthickness=1,
            padx=8,
            pady=3,
        )
        status_pill.pack(side=tk.RIGHT)

        self.led_canvas = tk.Canvas(status_pill, width=10, height=10, bg=BG_SURFACE, highlightthickness=0)
        self.led_canvas.pack(side=tk.LEFT, padx=(0, 5))
        self.led_dot = self.led_canvas.create_oval(1, 1, 9, 9, fill=TEXT_MUTED, outline="")

        tk.Label(
            status_pill,
            textvariable=self.service_status_var,
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=(self.mono_font, 8, "bold"),
        ).pack(side=tk.LEFT)

        # --- TARJETA 1: ENLACE QR, mDNS Y PIN ---
        conn_card = self._create_card(outer, "ENLACE LAN Y PIN DE SESIÓN", right_var=self.mdns_var)

        top_conn = tk.Frame(conn_card, bg=BG_SURFACE)
        top_conn.pack(fill=tk.X)

        qr_well = tk.Frame(
            top_conn,
            bg=BG_RECESSED,
            highlightbackground=BORDER_RIM,
            highlightthickness=1,
            padx=3,
            pady=3,
        )
        qr_well.pack(side=tk.LEFT, padx=(0, 12))

        self.qr_canvas = tk.Canvas(qr_well, width=114, height=114, bg=BG_RECESSED, highlightthickness=0)
        self.qr_canvas.pack()

        right_conn = tk.Frame(top_conn, bg=BG_SURFACE)
        right_conn.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        pin_row = tk.Frame(right_conn, bg=BG_SURFACE)
        pin_row.pack(fill=tk.X, pady=(0, 6))

        pin_well = tk.Frame(
            pin_row,
            bg=BG_RECESSED,
            highlightbackground=BORDER_RIM,
            highlightthickness=1,
            padx=6,
            pady=2,
        )
        pin_well.pack(side=tk.LEFT)

        tk.Label(
            pin_well,
            text="PIN INVITADO",
            bg=BG_RECESSED,
            fg=TEXT_MUTED,
            font=(self.mono_font, 7, "bold"),
        ).pack(anchor=tk.W, padx=4)

        ttk.Label(pin_well, textvariable=self.pin_var, style="Pin.TLabel").pack()

        self.copy_url_btn = ttk.Button(
            pin_row,
            text="Copiar URL",
            style="MiniKey.TButton",
            command=self._on_copy_url,
        )
        self.copy_url_btn.pack(side=tk.RIGHT, anchor=tk.S)

        net_grid = tk.Frame(right_conn, bg=BG_SURFACE)
        net_grid.pack(fill=tk.X)

        ttk.Label(net_grid, text="Acceso:", style="Muted.TLabel").grid(row=0, column=0, sticky=tk.W, pady=1)
        ttk.Label(net_grid, textvariable=self.url_var, style="MonoVal.TLabel").grid(
            row=0, column=1, sticky=tk.W, padx=(6, 0), pady=1
        )

        ttk.Label(net_grid, text="IP LAN:", style="Muted.TLabel").grid(row=1, column=0, sticky=tk.W, pady=1)
        ttk.Label(net_grid, textvariable=self.ip_var, style="Muted.TLabel").grid(
            row=1, column=1, sticky=tk.W, padx=(6, 0), pady=1
        )

        tk.Label(
            conn_card,
            text="Escanea el QR con la cámara del celular e instálalo en pantalla de inicio.",
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=(self.ui_font, 8),
        ).pack(anchor=tk.W, pady=(7, 0))
        
        self.error_lbl = tk.Label(
            conn_card,
            textvariable=self.error_var,
            bg="#2A1517",
            fg=DANGER_RED,
            highlightbackground=DANGER_RED,
            highlightthickness=1,
            font=(self.mono_font, 8),
            wraplength=440,
            justify=tk.LEFT,
            padx=8,
            pady=5,
        )

        # --- TARJETA 2: TELEMETRÍA EN VIVO ---
        live_card = self._create_card(outer, "TELEMETRÍA DE SESIÓN EN VIVO")

        live_grid = tk.Frame(live_card, bg=BG_SURFACE)
        live_grid.pack(fill=tk.X)

        ttk.Label(live_grid, text="Usuario activo:", style="Muted.TLabel").grid(row=0, column=0, sticky=tk.W, pady=3)
        ttk.Label(live_grid, textvariable=self.user_var, style="MonoVal.TLabel").grid(
            row=0, column=1, sticky=tk.W, padx=(10, 0), pady=3
        )

        ttk.Label(live_grid, text="Modo y sesión:", style="Muted.TLabel").grid(row=1, column=0, sticky=tk.W, pady=3)
        self.mode_badge_lbl = tk.Label(
            live_grid,
            textvariable=self.mode_var,
            bg=BG_KEYCAP,
            fg=BRAND_BLUE_LIGHT,
            highlightbackground=BORDER_RIM,
            highlightthickness=1,
            font=(self.mono_font, 8, "bold"),
            padx=8,
            pady=2,
        )
        self.mode_badge_lbl.grid(row=1, column=1, sticky=tk.W, padx=(10, 0), pady=3)

        # --- TARJETA 3: PERFILES VINCULADOS ---
        prof_card = self._create_card(outer, "PERFILES VINCULADOS EN ESTE PC", right_var=self.profiles_count_var)

        prof_container = tk.Frame(
            prof_card,
            bg=BG_RECESSED,
            highlightbackground=BORDER_RIM,
            highlightthickness=1,
            height=108,
        )
        prof_container.pack(fill=tk.X)
        prof_container.pack_propagate(False)

        self.prof_canvas = tk.Canvas(
            prof_container,
            bg=BG_RECESSED,
            highlightthickness=0,
            height=106,
        )
        scrollbar = ttk.Scrollbar(prof_container, orient=tk.VERTICAL, command=self.prof_canvas.yview)
        self.prof_list_frame = tk.Frame(self.prof_canvas, bg=BG_RECESSED)

        self.prof_list_frame.bind(
            "<Configure>",
            lambda e: self.prof_canvas.configure(scrollregion=self.prof_canvas.bbox("all")),
        )
        self.prof_window_id = self.prof_canvas.create_window((0, 0), window=self.prof_list_frame, anchor="nw")
        self.prof_canvas.bind(
            "<Configure>",
            lambda e: self.prof_canvas.itemconfigure(self.prof_window_id, width=e.width),
        )
        self.prof_canvas.configure(yscrollcommand=scrollbar.set)

        self.prof_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # --- BOTONERA INFERIOR ---
        btns = ttk.Frame(outer, style="Chassis.TFrame")
        btns.pack(fill=tk.X, pady=(2, 0))

        self.start_btn = ttk.Button(
            btns, text="Iniciar", style="PrimaryKey.TButton", command=self._on_start
        )
        self.start_btn.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=(0, 6))

        self.stop_btn = ttk.Button(
            btns, text="Detener", style="Keycap.TButton", command=self._on_stop
        )
        self.stop_btn.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=(0, 6))

        self.logout_btn = ttk.Button(
            btns, text="Cerrar sesión", style="DangerKey.TButton", command=self._on_logout_session
        )
        self.logout_btn.pack(side=tk.LEFT, expand=True, fill=tk.X)

    def _render_profiles_list(self, profiles: list[dict[str, Any]], force: bool = False) -> None:
        fingerprint = "|".join(f"{p.get('id')}:{p.get('name')}:{p.get('auth_mode')}" for p in profiles)
        if not force and fingerprint == self._last_profiles_fingerprint:
            return
        self._last_profiles_fingerprint = fingerprint
        self.profiles_count_var.set(str(len(profiles)))

        for child in self.prof_list_frame.winfo_children():
            child.destroy()

        if not profiles:
            tk.Label(
                self.prof_list_frame,
                text="Sin perfiles guardados. Conéctate como Invitado y créalo desde el celular.",
                bg=BG_RECESSED,
                fg=TEXT_MUTED,
                font=(self.ui_font, 8),
                wraplength=420,
                justify=tk.LEFT,
                padx=8,
                pady=10,
            ).pack(anchor=tk.W)
            return

        for prof in profiles:
            prof_id = str(prof.get("id", ""))
            prof_name = str(prof.get("name", "Perfil"))
            auth_mode = str(prof.get("auth_mode", "device_token"))
            mode_tag = "PIN Personal" if auth_mode == "personal_pin" else "1-Toque"

            row = tk.Frame(
                self.prof_list_frame,
                bg=BG_KEYCAP,
                highlightbackground=BORDER_RIM,
                highlightthickness=1,
                padx=8,
                pady=4,
            )
            row.pack(fill=tk.X, padx=4, pady=3)

            tk.Label(
                row,
                text=prof_name,
                bg=BG_KEYCAP,
                fg=TEXT_PRIMARY,
                font=(self.ui_font, 9, "bold"),
            ).pack(side=tk.LEFT)

            tk.Label(
                row,
                text=f"[{mode_tag}]",
                bg=BG_KEYCAP,
                fg=TEXT_MUTED,
                font=(self.mono_font, 8),
            ).pack(side=tk.LEFT, padx=(6, 0))

            ttk.Button(
                row,
                text="Revocar",
                style="MiniDanger.TButton",
                command=lambda pid=prof_id, pname=prof_name: self._on_revoke_profile(pid, pname),
            ).pack(side=tk.RIGHT)

    def _schedule_refresh(self) -> None:
        try:
            self.root.after(0, self._refresh_ui)
        except (tk.TclError, RuntimeError):
            pass

    def _refresh_ui(self, force_profiles: bool = False) -> None:
        running = self.service.is_running
        snap = self.service.get_session_snapshot()
        profiles = self.service.list_profiles()

        self._render_profiles_list(profiles, force=force_profiles)

        last_err = self.service.last_error
        if last_err:
            self.error_var.set(last_err)
            if not self.error_lbl.winfo_ismapped():
                self.error_lbl.pack(fill=tk.X, pady=(8, 0))
        else:
            self.error_var.set("")
            if self.error_lbl.winfo_ismapped():
                self.error_lbl.pack_forget()

        if running and self.service.pin:
            ip = self.service.lan_ip
            primary_url = self.service.primary_url
            self.pin_var.set(self.service.pin)
            self.ip_var.set(f"http://{ip}:{HTTP_PORT}")
            self.url_var.set(primary_url)
            self.mdns_var.set("mDNS .local OK" if self.service.mdns_active else "Solo IP LAN")
            self._draw_qr_code(primary_url)

            if snap.has_active_session:
                self.service_status_var.set("CONECTADO")
                self.led_canvas.itemconfigure(self.led_dot, fill=OK_GREEN)

                ip_txt = snap.client_ip or "LAN"
                self.user_var.set(f"{snap.user_name} ({ip_txt})")

                mode_label, mode_color = MODE_STYLES.get(snap.active_mode, ("MOUSE", BRAND_BLUE_HOVER))
                if snap.is_persistent:
                    sess_txt = "PERMANENTE"
                elif snap.remaining_seconds is not None:
                    sess_txt = f"INVITADO ({_format_duration_short(snap.remaining_seconds)})"
                else:
                    sess_txt = "INVITADO"

                self.mode_var.set(f"MODO {mode_label}  //  {sess_txt}")
                self.mode_badge_lbl.configure(fg=mode_color, highlightbackground=mode_color)
            else:
                self.service_status_var.set("ESPERANDO PIN")
                self.led_canvas.itemconfigure(self.led_dot, fill=BRAND_BLUE_HOVER)
                self.user_var.set("Libre (esperando vinculación)")
                self.mode_var.set("EN ESPERA")
                self.mode_badge_lbl.configure(fg=TEXT_SECONDARY, highlightbackground=BORDER_RIM)
        else:
            self.pin_var.set("------")
            self.ip_var.set("—")
            self.url_var.set("Servidor detenido")
            self.mdns_var.set("mDNS inactivo")
            self._draw_qr_code("")
            self.user_var.set("Sin sesión activa")
            self.mode_var.set("—")
            self.mode_badge_lbl.configure(fg=TEXT_MUTED, highlightbackground=BORDER_RIM)
            
            if last_err:
                self.service_status_var.set("ERROR")
                self.led_canvas.itemconfigure(self.led_dot, fill=DANGER_RED)
            else:
                self.service_status_var.set("DETENIDO")
                self.led_canvas.itemconfigure(self.led_dot, fill=TEXT_MUTED)

        self.start_btn.configure(state=tk.DISABLED if running else tk.NORMAL)
        self.stop_btn.configure(state=tk.NORMAL if running else tk.DISABLED)
        self.copy_url_btn.configure(state=tk.NORMAL if running else tk.DISABLED)
        self.logout_btn.configure(
            state=tk.NORMAL if (running and snap.has_active_session) else tk.DISABLED
        )

    def _on_copy_url(self) -> None:
        if not self.service.is_running:
            return
        url = self.service.primary_url
        self.root.clipboard_clear()
        self.root.clipboard_append(url)
        self.copy_url_btn.configure(text="¡Copiada!")
        self.root.after(1400, lambda: self.copy_url_btn.configure(text="Copiar URL"))

    def _on_revoke_profile(self, profile_id: str, profile_name: str) -> None:
        confirmed = messagebox.askyesno(
            "Revocar perfil",
            f"¿Eliminar el perfil '{profile_name}' de este PC?\n"
            "El celular perderá el acceso directo y deberá volver a ingresar el PIN del PC.",
            parent=self.root,
        )
        if not confirmed:
            return

        snap = self.service.get_session_snapshot()
        deleted = self.service.delete_profile(profile_id)
        if not deleted:
            messagebox.showwarning(
                "Perfil no encontrado",
                "El perfil ya no existía en el archivo local.",
                parent=self.root,
            )
        elif snap.has_active_session and snap.profile_id == profile_id:
            self.service.force_logout_session()
        self._refresh_ui(force_profiles=True)

    def _on_start(self) -> None:
        ok, err_msg = self.service.start()
        self._refresh_ui(force_profiles=True)
        if not ok and err_msg:
            messagebox.showerror("Error al iniciar ECO", err_msg, parent=self.root)


    def _on_stop(self) -> None:
        self.service.stop()
        self._refresh_ui()

    def _on_logout_session(self) -> None:
        self.service.force_logout_session()
        self._refresh_ui()

    def _on_close(self) -> None:
        self.service.stop()
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    EcoDesktopApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()