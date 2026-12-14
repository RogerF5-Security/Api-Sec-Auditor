"""GUI de api-sec-auditor.

Interfaz gráfica ligera sobre la misma lógica del CLI (`run_audit`): no duplica
checks ni runners, sólo construye la configuración y delega. La auditoría corre
en un hilo aparte para no congelar la UI; el resultado se vuelca de forma segura
al hilo de Tkinter mediante una cola y `after()`.

Funciones:
  - Tema oscuro por defecto con selector en vivo (Sistema/Oscuro/Claro).
  - Recuerda la última configuración y mantiene una lista de configs recientes.
  - Opción de abrir el reporte automáticamente al terminar.
  - Cancelación cooperativa (las peticiones en vuelo terminan por timeout; no se
    escribe el reporte si se cancela).
  - Tabla de hallazgos con filtro por severidad y búsqueda de texto; doble clic
    abre el detalle (descripción, evidencia redactada, remediación, referencias).

Seguridad (idéntica al CLI):
  - TLS verificado por defecto; el switch "TLS inseguro" exige confirmación.
  - Gate de alcance (allowlist) antes de emitir cualquier petición.
  - Secretos redactados por los propios checks/modelos.
  - Sin rutinas de explotación ni DoS. Uso sólo en auditorías autorizadas.

Depende de customtkinter si está disponible; si no, cae a ttk (stdlib).
"""
from __future__ import annotations

import io
import os
import csv
import json
import queue
import threading
import traceback
import contextlib
import webbrowser
from datetime import datetime
from types import SimpleNamespace

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    import customtkinter as ctk  # type: ignore
    _HAS_CTK = True
except Exception:  # pragma: no cover - fallback de portabilidad
    ctk = None  # type: ignore
    _HAS_CTK = False

from ._version import __version__
from .models import Status
from .scope import ScopeError
from . import reporter
from .cli import _load_config, run_audit


CHECK_IDS = ["availability", "headers_cors_tls", "auth", "surface", "api_posture"]
# Perfiles rápidos de selección de checks.
CHECK_PROFILES = {
    "Completo": CHECK_IDS,
    "Pasivo (SaaS/terceros)": ["availability", "headers_cors_tls"],
    "Solo transporte": ["availability", "headers_cors_tls"],
    "Solo auth/superficie": ["auth", "surface", "api_posture"],
}

# Runners de herramientas de API que se autolocalizan en el arsenal (sin rutas).
# (clave de config, etiqueta en la GUI)
API_RUNNERS = [
    ("graphw00f", "graphw00f (GraphQL)"),
    ("jwt_tool", "jwt_tool (JWT)"),
]

SEV_COLORS = {
    "Crítica":     "#dc2626",
    "Alta":        "#ea580c",
    "Media":       "#ca8a04",
    "Baja":        "#2563eb",
    "Informativa": "#6b7280",
}
SEV_ORDER = ["Crítica", "Alta", "Media", "Baja", "Informativa"]
THEME_MAP = {"Sistema": "System", "Oscuro": "Dark", "Claro": "Light"}
MAX_RECENT = 8

SETTINGS_DIR = os.path.join(
    os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "api-sec-auditor")
SETTINGS_PATH = os.path.join(SETTINGS_DIR, "gui_settings.json")


# --------------------------------------------------------------------------- #
#  Persistencia de preferencias (no incluye secretos ni contenido sensible)
# --------------------------------------------------------------------------- #
def _load_settings() -> dict:
    try:
        with open(SETTINGS_PATH, "r", encoding="utf-8") as fh:
            d = json.load(fh)
            return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save_settings(data: dict) -> None:
    try:
        os.makedirs(SETTINGS_DIR, exist_ok=True)
        with open(SETTINGS_PATH, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    except Exception:
        pass  # las preferencias son un lujo, nunca deben romper la app


# --------------------------------------------------------------------------- #
#  Arranque de la auditoría (fuera del hilo de UI)
# --------------------------------------------------------------------------- #
def _run_audit_job(cfg: dict, args: SimpleNamespace, cancel_event: threading.Event | None = None):
    """Ejecuta la auditoría y escribe reporte(s). Devuelve (summary, stderr, written).

    Si `cancel_event` está activo cuando `run_audit` retorna, NO se escribe nada
    y `written=False`. Las peticiones en vuelo no se pueden abortar a mitad; su
    duración está acotada por el timeout por petición.
    """
    err_buf = io.StringIO()
    with contextlib.redirect_stderr(err_buf):
        summary = run_audit(cfg, args)

    if cancel_event is not None and cancel_event.is_set():
        return summary, err_buf.getvalue(), False

    html = reporter.render(summary)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(html)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(summary.to_dict(), fh, ensure_ascii=False, indent=2)
    if getattr(args, "md_out", None):
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(reporter.render_markdown(summary))

    return summary, err_buf.getvalue(), True


# --------------------------------------------------------------------------- #
#  Aplicación
# --------------------------------------------------------------------------- #
class AuditorGUI:
    def __init__(self):
        self.settings = _load_settings()
        theme = self.settings.get("theme", "Oscuro")
        if theme not in THEME_MAP:
            theme = "Oscuro"

        if _HAS_CTK:
            ctk.set_appearance_mode(THEME_MAP[theme])
            ctk.set_default_color_theme("blue")
            self.root = ctk.CTk()
        else:
            self.root = tk.Tk()

        self.root.title(f"api-sec-auditor  ·  GUI  v{__version__}")
        self.root.geometry("1120x820")
        self.root.minsize(960, 680)

        self._queue: "queue.Queue[tuple]" = queue.Queue()
        self._running = False
        self._cancel = threading.Event()
        self._last_output: str | None = None
        self._findings: list = []       # hallazgos fail/warn del último run
        self._item_find: dict = {}      # iid de Treeview -> Finding

        s = self.settings
        self.var_theme = tk.StringVar(value=theme)
        self.var_config = tk.StringVar(value=s.get("config", ""))
        self.var_output = tk.StringVar(value=s.get("output", "reporte_api.html"))
        self.var_json = tk.StringVar(value=s.get("json", ""))
        self.var_md = tk.StringVar(value=s.get("md", ""))
        self.var_workdir = tk.StringVar(value=s.get("workdir", ""))
        self.var_timeout = tk.StringVar(value=str(s.get("timeout", "15")))
        self.var_autoscope = tk.BooleanVar(value=s.get("autoscope", False))
        self.var_insecure = tk.BooleanVar(value=False)  # nunca se persiste activo
        self.var_autoopen = tk.BooleanVar(value=s.get("autoopen", True))
        saved_checks = s.get("checks") or CHECK_IDS
        self.var_checks = {cid: tk.BooleanVar(value=(cid in saved_checks)) for cid in CHECK_IDS}
        saved_runners = s.get("api_runners") or []
        self.var_runners = {name: tk.BooleanVar(value=(name in saved_runners))
                            for name, _ in API_RUNNERS}
        self.sarif_files: list[str] = []
        self.recent: list[str] = [p for p in s.get("recent", []) if isinstance(p, str)]

        self.var_profile = tk.StringVar(value="Completo")
        self.var_recent = tk.StringVar(value="")
        self.var_filter_sev = tk.StringVar(value="Todas")
        self.var_filter_txt = tk.StringVar(value="")

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(120, self._drain_queue)

    # ---- helpers de widgets (ctk o ttk) ---------------------------------- #
    def _frame(self, parent, **kw):
        return ctk.CTkFrame(parent, **kw) if _HAS_CTK else ttk.Frame(parent, **kw)

    def _label(self, parent, text, **kw):
        return ctk.CTkLabel(parent, text=text, **kw) if _HAS_CTK else ttk.Label(parent, text=text, **kw)

    def _entry(self, parent, textvariable, **kw):
        if _HAS_CTK:
            return ctk.CTkEntry(parent, textvariable=textvariable, **kw)
        return ttk.Entry(parent, textvariable=textvariable, **kw)

    def _button(self, parent, text, command, **kw):
        if _HAS_CTK:
            return ctk.CTkButton(parent, text=text, command=command, **kw)
        return ttk.Button(parent, text=text, command=command, **kw)

    def _switch(self, parent, text, variable, command=None):
        if _HAS_CTK:
            return ctk.CTkSwitch(parent, text=text, variable=variable, command=command)
        return ttk.Checkbutton(parent, text=text, variable=variable, command=command)

    def _check(self, parent, text, variable):
        if _HAS_CTK:
            return ctk.CTkCheckBox(parent, text=text, variable=variable)
        return ttk.Checkbutton(parent, text=text, variable=variable)

    def _font(self, size, weight="normal"):
        return ctk.CTkFont(size=size, weight=weight) if _HAS_CTK else (None, size, weight)

    # ---- construcción de la UI ------------------------------------------- #
    def _build_ui(self):
        pad = {"padx": 10, "pady": 6}

        # Cabecera con selector de tema
        header = self._frame(self.root)
        header.pack(fill="x", padx=12, pady=(12, 4))
        self._label(header, "API Security Auditor", font=self._font(20, "bold")).pack(side="left")
        self._label(header, "Detección de vulnerabilidades de APIs · OWASP API Top 10 2023 · sólo uso autorizado"
                    ).pack(side="left", padx=(12, 0))
        if _HAS_CTK:
            seg = ctk.CTkSegmentedButton(header, values=list(THEME_MAP.keys()),
                                         variable=self.var_theme, command=self._on_theme)
            seg.pack(side="right")
        else:
            cb = ttk.Combobox(header, values=list(THEME_MAP.keys()),
                              textvariable=self.var_theme, state="readonly", width=10)
            cb.pack(side="right")
        self._label(header, "Tema:").pack(side="right", padx=(0, 6))

        body = self._frame(self.root)
        body.pack(fill="both", expand=True, padx=12, pady=6)
        body.columnconfigure(0, weight=0)
        body.columnconfigure(1, weight=1)

        r = 0
        # Config + recientes
        self._label(body, "Configuración (YAML/JSON):").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        self._entry(row, self.var_config).pack(side="left", fill="x", expand=True)
        self._button(row, "Examinar…", self._pick_config, width=110).pack(side="left", padx=(8, 0))
        r += 1

        self._label(body, "Recientes:").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        self.cmb_recent = ttk.Combobox(row, values=self.recent, textvariable=self.var_recent,
                                       state="readonly")
        self.cmb_recent.pack(side="left", fill="x", expand=True)
        self.cmb_recent.bind("<<ComboboxSelected>>", self._on_recent)
        self._button(row, "Olvidar", self._forget_recent, width=90).pack(side="left", padx=(8, 0))
        r += 1

        # Output HTML
        self._label(body, "Reporte HTML:").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        self._entry(row, self.var_output).pack(side="left", fill="x", expand=True)
        self._button(row, "Guardar como…", lambda: self._pick_save(self.var_output, ".html"),
                     width=130).pack(side="left", padx=(8, 0))
        r += 1

        # JSON
        self._label(body, "Volcado JSON (opcional):").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        self._entry(row, self.var_json).pack(side="left", fill="x", expand=True)
        self._button(row, "Guardar como…", lambda: self._pick_save(self.var_json, ".json"),
                     width=130).pack(side="left", padx=(8, 0))
        r += 1

        # Informe Markdown
        self._label(body, "Informe Markdown (opcional):").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        self._entry(row, self.var_md).pack(side="left", fill="x", expand=True)
        self._button(row, "Guardar como…", lambda: self._pick_save(self.var_md, ".md"),
                     width=130).pack(side="left", padx=(8, 0))
        r += 1

        # Checks
        self._label(body, "Checks:").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        for cid in CHECK_IDS:
            self._check(row, cid, self.var_checks[cid]).pack(side="left", padx=(0, 14))
        self._label(row, "Perfil:").pack(side="left", padx=(12, 4))
        cbp = ttk.Combobox(row, values=list(CHECK_PROFILES.keys()), textvariable=self.var_profile,
                           state="readonly", width=20)
        cbp.pack(side="left")
        cbp.bind("<<ComboboxSelected>>", self._apply_profile)
        r += 1

        # Opciones
        self._label(body, "Opciones:").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        self._label(row, "Timeout (s):").pack(side="left")
        self._entry(row, self.var_timeout, width=70).pack(side="left", padx=(6, 18))
        self._switch(row, "Auto-scope", self.var_autoscope).pack(side="left", padx=(0, 16))
        self._switch(row, "Abrir reporte al terminar", self.var_autoopen).pack(side="left", padx=(0, 16))
        self._switch(row, "TLS inseguro", self.var_insecure,
                     command=self._on_insecure_toggle).pack(side="left")
        r += 1

        # Workdir
        self._label(body, "Workdir runners (opcional):").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        self._entry(row, self.var_workdir).pack(side="left", fill="x", expand=True)
        self._button(row, "Carpeta…", self._pick_workdir, width=110).pack(side="left", padx=(8, 0))
        r += 1

        # SARIF
        self._label(body, "Importar SARIF (opcional):").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        self.lbl_sarif = self._label(row, "(ninguno)")
        self.lbl_sarif.pack(side="left", fill="x", expand=True)
        self._button(row, "Añadir…", self._add_sarif, width=100).pack(side="left", padx=(8, 0))
        self._button(row, "Limpiar", self._clear_sarif, width=90).pack(side="left", padx=(6, 0))
        r += 1

        # Runners de API (se autolocalizan en el arsenal; no destructivos)
        self._label(body, "Runners de API:").grid(row=r, column=0, sticky="w", **pad)
        row = self._frame(body); row.grid(row=r, column=1, sticky="ew", **pad)
        for name, lbl in API_RUNNERS:
            self._switch(row, lbl, self.var_runners[name]).pack(side="left", padx=(0, 16))
        self._label(row, "(graphw00f: fingerprint del motor GraphQL · jwt_tool: decodifica el "
                    "Bearer del objetivo, sin ataques)").pack(side="left", padx=(8, 0))
        r += 1

        # Acciones
        actions = self._frame(body); actions.grid(row=r, column=0, columnspan=2, sticky="ew", **pad)
        self.btn_run = self._button(actions, "▶  Ejecutar auditoría", self._on_run, width=200)
        self.btn_run.pack(side="left")
        self.btn_cancel = self._button(actions, "■ Cancelar", self._on_cancel, width=110)
        self.btn_cancel.pack(side="left", padx=(10, 0))
        self.btn_cancel.configure(state="disabled")
        self.btn_open = self._button(actions, "Abrir reporte", self._open_report, width=130)
        self.btn_open.pack(side="left", padx=(10, 0))
        self._set_state(self.btn_open, False)
        self.btn_csv = self._button(actions, "Exportar CSV", self._export_csv, width=120)
        self.btn_csv.pack(side="left", padx=(10, 0))
        self._set_state(self.btn_csv, False)
        if _HAS_CTK:
            self.progress = ctk.CTkProgressBar(actions, mode="indeterminate")
        else:
            self.progress = ttk.Progressbar(actions, mode="indeterminate")
        self.progress.pack(side="right", fill="x", expand=True, padx=(16, 0))
        r += 1

        # Badges de severidad
        self.badges = self._frame(body); self.badges.grid(row=r, column=0, columnspan=2, sticky="ew", **pad)
        self.badge_lbls: dict[str, tk.Widget] = {}
        for sev in SEV_ORDER:
            b = tk.Label(self.badges, text=f"{sev}: 0", bg=SEV_COLORS[sev], fg="white",
                         font=("Segoe UI", 10, "bold"), padx=10, pady=4)
            b.pack(side="left", padx=(0, 8))
            self.badge_lbls[sev] = b
        r += 1

        # Notebook: hallazgos + log
        nb = ttk.Notebook(body)
        nb.grid(row=r, column=0, columnspan=2, sticky="nsew", **pad)
        body.rowconfigure(r, weight=1)

        # Tab hallazgos (con barra de filtro)
        tab_f = ttk.Frame(nb); nb.add(tab_f, text="Hallazgos")
        bar = ttk.Frame(tab_f); bar.pack(fill="x", padx=4, pady=4)
        ttk.Label(bar, text="Severidad:").pack(side="left")
        ttk.Combobox(bar, values=["Todas"] + SEV_ORDER, textvariable=self.var_filter_sev,
                     state="readonly", width=12).pack(side="left", padx=(4, 12))
        ttk.Label(bar, text="Buscar:").pack(side="left")
        ent = ttk.Entry(bar, textvariable=self.var_filter_txt, width=30)
        ent.pack(side="left", padx=(4, 12))
        ttk.Label(bar, text="(doble clic en un hallazgo para ver el detalle)"
                  ).pack(side="right")
        self.var_filter_sev.trace_add("write", lambda *_: self._apply_filter())
        self.var_filter_txt.trace_add("write", lambda *_: self._apply_filter())

        tree_wrap = ttk.Frame(tab_f); tree_wrap.pack(fill="both", expand=True, padx=4, pady=(0, 4))
        cols = ("sev", "estado", "titulo", "objetivo", "cwe")
        self.tree = ttk.Treeview(tree_wrap, columns=cols, show="headings")
        for c, txt, w in [("sev", "Severidad", 90), ("estado", "Estado", 80),
                          ("titulo", "Título", 380), ("objetivo", "Objetivo", 260),
                          ("cwe", "CWE", 110)]:
            self.tree.heading(c, text=txt)
            self.tree.column(c, width=w, anchor="w")
        for sev, color in SEV_COLORS.items():
            self.tree.tag_configure(sev, foreground=color)
        vsb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", self._on_finding_detail)

        # Tab log
        tab_l = ttk.Frame(nb); nb.add(tab_l, text="Log")
        self.log = tk.Text(tab_l, height=10, wrap="word", bg="#0b1220", fg="#d1d5db",
                           insertbackground="#d1d5db", font=("Consolas", 9), relief="flat")
        lsb = ttk.Scrollbar(tab_l, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=lsb.set, state="disabled")
        self.log.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")

    # ---- tema ------------------------------------------------------------ #
    def _on_theme(self, *_):
        if _HAS_CTK:
            ctk.set_appearance_mode(THEME_MAP.get(self.var_theme.get(), "Dark"))

    def _apply_profile(self, *_):
        sel = CHECK_PROFILES.get(self.var_profile.get())
        if sel is None:
            return
        for cid in CHECK_IDS:
            self.var_checks[cid].set(cid in sel)

    # ---- recientes ------------------------------------------------------- #
    def _remember_recent(self, path: str):
        if not path:
            return
        path = os.path.abspath(path)
        if path in self.recent:
            self.recent.remove(path)
        self.recent.insert(0, path)
        self.recent = self.recent[:MAX_RECENT]
        self.cmb_recent.configure(values=self.recent)

    def _on_recent(self, *_):
        p = self.var_recent.get()
        if p and os.path.isfile(p):
            self.var_config.set(p)
            self._autofill_outputs(p)
        elif p:
            messagebox.showwarning("No existe", f"El archivo ya no existe:\n{p}")

    def _forget_recent(self):
        self.recent.clear()
        self.cmb_recent.configure(values=[])
        self.var_recent.set("")

    # ---- selección de ficheros ------------------------------------------- #
    def _autofill_outputs(self, config_path: str):
        base = os.path.dirname(config_path)
        if self.var_output.get() in ("", "reporte_api.html"):
            self.var_output.set(os.path.join(base, "reporte_api.html"))
        if not self.var_json.get():
            self.var_json.set(os.path.join(base, "reporte_api.json"))
        if not self.var_md.get():
            self.var_md.set(os.path.join(base, "reporte_api.md"))

    def _pick_config(self):
        p = filedialog.askopenfilename(
            title="Selecciona la configuración",
            filetypes=[("Config", "*.yaml *.yml *.json"), ("Todos", "*.*")])
        if not p:
            return
        self.var_config.set(p)
        self._autofill_outputs(p)

    def _pick_save(self, var, ext):
        p = filedialog.asksaveasfilename(
            defaultextension=ext,
            filetypes=[(ext.upper().lstrip("."), f"*{ext}"), ("Todos", "*.*")])
        if p:
            var.set(p)

    def _pick_workdir(self):
        p = filedialog.askdirectory(title="Carpeta de salidas de runners")
        if p:
            self.var_workdir.set(p)

    def _add_sarif(self):
        ps = filedialog.askopenfilenames(
            title="Archivos SARIF/JSON",
            filetypes=[("SARIF/JSON", "*.sarif *.json"), ("Todos", "*.*")])
        for p in ps:
            if p not in self.sarif_files:
                self.sarif_files.append(p)
        self._refresh_sarif()

    def _clear_sarif(self):
        self.sarif_files.clear()
        self._refresh_sarif()

    def _refresh_sarif(self):
        if not self.sarif_files:
            txt = "(ninguno)"
        else:
            txt = f"{len(self.sarif_files)} archivo(s): " + ", ".join(
                os.path.basename(p) for p in self.sarif_files)
        self.lbl_sarif.configure(text=txt)

    # ---- switch TLS inseguro --------------------------------------------- #
    def _on_insecure_toggle(self):
        if self.var_insecure.get():
            ok = messagebox.askyesno(
                "Desactivar verificación TLS",
                "Vas a DESACTIVAR la verificación de certificados TLS.\n\n"
                "Úsalo sólo si la auditoría lo autoriza explícitamente: expone la "
                "sesión a interceptación (MITM) y las evidencias no garantizan la "
                "identidad del servidor.\n\n¿Continuar?",
                icon="warning")
            if not ok:
                self.var_insecure.set(False)

    # ---- ejecución -------------------------------------------------------- #
    def _collect_args(self) -> SimpleNamespace | None:
        config = self.var_config.get().strip()
        if not config:
            messagebox.showerror("Falta configuración", "Selecciona un archivo de configuración.")
            return None
        if not os.path.isfile(config):
            messagebox.showerror("Configuración inexistente", f"No existe el archivo:\n{config}")
            return None
        try:
            timeout = float(self.var_timeout.get())
            if timeout <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Timeout inválido", "El timeout debe ser un número mayor que 0.")
            return None

        selected = [cid for cid in CHECK_IDS if self.var_checks[cid].get()]
        if not selected:
            messagebox.showerror("Sin checks", "Selecciona al menos un check.")
            return None

        output = self.var_output.get().strip() or "reporte_api.html"
        return SimpleNamespace(
            config=config,
            output=output,
            json_out=(self.var_json.get().strip() or None),
            md_out=(self.var_md.get().strip() or None),
            checks=",".join(selected),
            timeout=timeout,
            insecure=self.var_insecure.get(),
            auto_scope=self.var_autoscope.get(),
            sarif=list(self.sarif_files),
            workdir=(self.var_workdir.get().strip() or None),
            api_runners=[name for name, _ in API_RUNNERS if self.var_runners[name].get()],
        )

    def _on_run(self):
        if self._running:
            return
        args = self._collect_args()
        if args is None:
            return

        self._remember_recent(args.config)
        self._cancel.clear()
        self._running = True
        self._set_state(self.btn_run, False)
        self._set_state(self.btn_cancel, True)
        self._set_state(self.btn_open, False)
        self._set_state(self.btn_csv, False)
        self.tree.delete(*self.tree.get_children())
        self._findings = []
        self._item_find = {}
        self._reset_badges()
        self._log_clear()
        self.progress.start()
        self._log(f"[{self._ts()}] Iniciando auditoría…")
        self._log(f"    Config:  {args.config}")
        self._log(f"    Checks:  {args.checks}")
        self._log(f"    Timeout: {args.timeout}s · auto-scope={args.auto_scope} · insecure={args.insecure}")
        if getattr(args, "api_runners", None):
            self._log(f"    Runners API: {', '.join(args.api_runners)}")
        if args.insecure:
            self._log("    [!] TLS SIN VERIFICAR (--insecure).")

        threading.Thread(target=self._worker, args=(args,), daemon=True).start()

    def _on_cancel(self):
        if not self._running:
            return
        self._cancel.set()
        self._set_state(self.btn_cancel, False)
        self._log(f"[{self._ts()}] Cancelando… (las peticiones en vuelo terminan por timeout; "
                  "no se escribirá el reporte)")

    def _worker(self, args: SimpleNamespace):
        try:
            cfg = _load_config(args.config)
            # Activa en la config los runners de API seleccionados en la GUI,
            # preservando cualquier ajuste (script/python/timeout/token) del archivo.
            for name in getattr(args, "api_runners", []) or []:
                cfg.setdefault("runners", {}).setdefault(name, {})["enabled"] = True
            summary, stderr_text, written = _run_audit_job(cfg, args, self._cancel)
            self._queue.put(("done", summary, stderr_text, args, written))
        except SystemExit as e:
            self._queue.put(("error", str(e.code) if e.code is not None else "Error de ejecución"))
        except ScopeError as e:
            self._queue.put(("error", f"Error de alcance: {e}"))
        except Exception:
            self._queue.put(("error", traceback.format_exc()))

    # ---- cola / actualización de UI -------------------------------------- #
    def _drain_queue(self):
        try:
            while True:
                msg = self._queue.get_nowait()
                kind = msg[0]
                if kind == "done":
                    self._on_done(*msg[1:])
                elif kind == "error":
                    self._on_error(msg[1])
        except queue.Empty:
            pass
        self.root.after(120, self._drain_queue)

    def _finish_running(self):
        self.progress.stop()
        self._running = False
        self._set_state(self.btn_run, True)
        self._set_state(self.btn_cancel, False)

    def _on_done(self, summary, stderr_text, args, written):
        self._finish_running()

        if stderr_text.strip():
            for line in stderr_text.strip().splitlines():
                self._log("    " + line)

        if not written:
            self._log(f"[{self._ts()}] Auditoría CANCELADA. No se generó reporte.")
            return

        counts = summary.counts()
        for sev, lbl in self.badge_lbls.items():
            lbl.configure(text=f"{sev}: {counts.get(sev, 0)}")

        self._findings = [f for f in summary.findings if f.status in (Status.FAIL, Status.WARN)]
        self._findings.sort(key=lambda f: (-f.severity.rank, f.title))
        self._apply_filter()

        n = len(self._findings)
        self._log(f"[{self._ts()}] Auditoría completa. Objetivos: {len(summary.targets)} · "
                  f"Hallazgos (fail/warn): {n} "
                  f"[C:{counts['Crítica']} A:{counts['Alta']} M:{counts['Media']} "
                  f"B:{counts['Baja']} I:{counts['Informativa']}]")
        if summary.runners:
            self._log(f"[{self._ts()}] Runners externos:")
            for rres in summary.runners:
                self._log(f"    · {rres.name}: {rres.status.value}"
                          + (f" — {(rres.detail or '').strip()[:140]}" if rres.detail else ""))
        self._last_output = os.path.abspath(args.output)
        self._log(f"[+] Reporte HTML: {self._last_output}")
        if args.json_out:
            self._log(f"[+] JSON:        {os.path.abspath(args.json_out)}")
        if getattr(args, "md_out", None):
            self._log(f"[+] Markdown:    {os.path.abspath(args.md_out)}")
        self._set_state(self.btn_open, True)
        self._set_state(self.btn_csv, True)

        if self.var_autoopen.get():
            self._open_report()
        else:
            messagebox.showinfo("Auditoría completa",
                                f"Objetivos: {len(summary.targets)}\nHallazgos (fail/warn): {n}\n\n"
                                f"Reporte:\n{self._last_output}")

    def _on_error(self, text: str):
        self._finish_running()
        self._log(f"[{self._ts()}] ERROR:")
        for line in str(text).splitlines():
            self._log("    " + line)
        messagebox.showerror("Error en la auditoría", str(text)[:1500])

    # ---- tabla de hallazgos / filtro / detalle --------------------------- #
    def _apply_filter(self):
        sev = self.var_filter_sev.get()
        txt = self.var_filter_txt.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        self._item_find = {}
        for f in self._findings:
            if sev != "Todas" and f.severity.value != sev:
                continue
            if txt and txt not in (f.title + " " + f.target + " " + f.cwe + " "
                                   + f.description).lower():
                continue
            iid = self.tree.insert("", "end",
                                   values=(f.severity.value, f.status.value, f.title,
                                           f.target, f.cwe or "—"),
                                   tags=(f.severity.value,))
            self._item_find[iid] = f

    def _on_finding_detail(self, _event):
        sel = self.tree.selection()
        if not sel:
            return
        f = self._item_find.get(sel[0])
        if f is None:
            return
        self._show_detail(f)

    def _show_detail(self, f):
        win = ctk.CTkToplevel(self.root) if _HAS_CTK else tk.Toplevel(self.root)
        win.title(f"{f.id} · {f.title}")
        win.geometry("760x620")
        try:
            win.transient(self.root)
        except Exception:
            pass

        txt = tk.Text(win, wrap="word", font=("Consolas", 10), relief="flat",
                      bg="#0b1220", fg="#e5e7eb", insertbackground="#e5e7eb", padx=12, pady=12)
        vsb = ttk.Scrollbar(win, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)

        def line(s=""):
            txt.insert("end", s + "\n")

        line(f"{f.id}  —  {f.title}")
        line("=" * 72)
        line(f"Severidad : {f.severity.value}")
        line(f"Estado    : {f.status.value}")
        line(f"Check     : {f.check}")
        line(f"Objetivo  : {f.target}")
        if f.cwe:
            line(f"CWE       : {f.cwe}")
        if f.owasp:
            line(f"OWASP     : {f.owasp}")
        line()
        line("DESCRIPCIÓN")
        line("-" * 72)
        line(f.description or "(sin descripción)")
        line()
        line("REMEDIACIÓN")
        line("-" * 72)
        line(f.remediation or "(sin remediación)")
        if f.references:
            line()
            line("REFERENCIAS")
            line("-" * 72)
            for ref in f.references:
                line(f"  • {ref}")
        line()
        line("EVIDENCIA (redactada)")
        line("-" * 72)
        if not f.evidence:
            line("(sin evidencia asociada)")
        for i, p in enumerate(f.evidence, 1):
            line(f"[{i}] {p.method} {p.url}")
            meta = []
            if p.status_code is not None:
                meta.append(f"HTTP {p.status_code}")
            if p.latency_ms is not None:
                meta.append(f"{p.latency_ms:.0f} ms")
            if p.reason:
                meta.append(p.reason)
            if meta:
                line("    " + " · ".join(meta))
            if p.redirected_to:
                line(f"    → redirige a: {p.redirected_to}")
            if p.tls_verified is False:
                line(f"    [!] TLS no verificado: {p.tls_error or 'sin detalle'}")
            if p.error:
                line(f"    error: {p.error}")
            if p.headers:
                line("    cabeceras:")
                for k, v in p.headers.items():
                    line(f"      {k}: {v}")
            if p.body_snippet:
                line("    cuerpo (fragmento):")
                for bl in p.body_snippet.splitlines()[:12]:
                    line(f"      {bl}")
            line()

        txt.configure(state="disabled")
        self._button(win, "Cerrar", win.destroy, width=110).pack(pady=8) if _HAS_CTK else \
            ttk.Button(win, text="Cerrar", command=win.destroy).pack(pady=8)

    # ---- utilidades de UI ------------------------------------------------- #
    @staticmethod
    def _set_state(widget, enabled: bool):
        widget.configure(state=("normal" if enabled else "disabled"))

    def _open_report(self):
        if self._last_output and os.path.isfile(self._last_output):
            webbrowser.open(f"file:///{self._last_output.replace(os.sep, '/')}")
        else:
            messagebox.showwarning("Sin reporte", "Aún no se ha generado un reporte.")

    def _export_csv(self):
        if not self._findings:
            messagebox.showwarning("Sin hallazgos", "No hay hallazgos que exportar.")
            return
        default = "hallazgos.csv"
        if self._last_output:
            default = os.path.splitext(self._last_output)[0] + "_hallazgos.csv"
        path = filedialog.asksaveasfilename(
            title="Exportar hallazgos a CSV", defaultextension=".csv",
            initialfile=os.path.basename(default),
            filetypes=[("CSV", "*.csv"), ("Todos", "*.*")])
        if not path:
            return
        cols = ["severidad", "estado", "id", "check", "owasp", "cwe",
                "objetivo", "titulo", "descripcion", "remediacion", "referencias"]
        try:
            # utf-8-sig para que Excel (Windows) respete los acentos.
            with open(path, "w", encoding="utf-8-sig", newline="") as fh:
                w = csv.writer(fh, delimiter=";")
                w.writerow(cols)
                for f in self._findings:
                    w.writerow([
                        f.severity.value, f.status.value, f.id, f.check, f.owasp, f.cwe,
                        f.target, f.title, f.description, f.remediation,
                        " | ".join(f.references or []),
                    ])
        except OSError as e:
            messagebox.showerror("Error al exportar", str(e))
            return
        self._log(f"[+] CSV exportado: {os.path.abspath(path)} ({len(self._findings)} hallazgos)")
        messagebox.showinfo("CSV exportado",
                            f"{len(self._findings)} hallazgos exportados a:\n{path}")

    def _reset_badges(self):
        for sev, lbl in self.badge_lbls.items():
            lbl.configure(text=f"{sev}: 0")

    def _log(self, text: str):
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _log_clear(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    @staticmethod
    def _ts() -> str:
        return datetime.now().strftime("%H:%M:%S")

    # ---- cierre / persistencia ------------------------------------------- #
    def _collect_settings(self) -> dict:
        return {
            "theme": self.var_theme.get(),
            "config": self.var_config.get().strip(),
            "output": self.var_output.get().strip(),
            "json": self.var_json.get().strip(),
            "md": self.var_md.get().strip(),
            "workdir": self.var_workdir.get().strip(),
            "timeout": self.var_timeout.get().strip(),
            "autoscope": bool(self.var_autoscope.get()),
            "autoopen": bool(self.var_autoopen.get()),
            "checks": [cid for cid in CHECK_IDS if self.var_checks[cid].get()],
            "api_runners": [name for name, _ in API_RUNNERS if self.var_runners[name].get()],
            "recent": self.recent,
        }

    def _on_close(self):
        _save_settings(self._collect_settings())
        self.root.destroy()

    def run(self):
        self.root.mainloop()


def main() -> int:
    AuditorGUI().run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
