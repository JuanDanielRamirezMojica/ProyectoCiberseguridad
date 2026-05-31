"""
app_firma.py - Interfaz Gráfica para Firma Digital + Cadena de Custodia
========================================================================
Front-end visual para GenSig.py, VerSig.py, ChainSig.py y ChainVer.py.
Toda la lógica criptográfica vive en esos cuatro archivos.

Uso:
    python app_firma.py

Requiere que GenSig.py, VerSig.py, ChainSig.py y ChainVer.py
estén en la misma carpeta.
"""

import os
import json
import hashlib
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog
from datetime import datetime, timezone

# ── Importar lógica desde los módulos CLI ──────────────────────────────────────
from GenSig import generate_keys, sign_file, save_public_key, save_private_key, load_private_key, save_signature
from VerSig import verify_file
from ChainSig import add_to_chain, load_chain, DEFAULT_CHAIN
from ChainVer import verify_chain

# ─────────────────────────────────────────────
# COLORES  (sin cambios respecto al original)
# ─────────────────────────────────────────────
BG      = "#0f1117"
PANEL   = "#1a1d27"
BORDER  = "#2a2d3e"
ACCENT  = "#6c63ff"
ACCENT2 = "#e39afa"
TEXT    = "#e8e8f0"
SUBTEXT = "#6b6d82"
SUCCESS = "#12d900"
ERROR   = "#ff5c7a"
WARNING = "#f5a623"

# Colores adicionales para pestaña CADENA
CARD_OK  = "#12201a"   # fondo tarjeta válida
CARD_ERR = "#22101a"   # fondo tarjeta inválida
GOLD     = "#f5c842"   # índice del eslabón


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Firma Digital RSA")
        self.geometry("700x820")
        self.resizable(False, False)
        self.configure(bg=BG)

        # Variables FIRMAR
        self.doc_path     = tk.StringVar(value="")
        self.privkey_path = tk.StringVar(value="")

        # Variables VERIFICAR
        self.pubkey_ver = tk.StringVar(value="")
        self.sig_ver    = tk.StringVar(value="")
        self.doc_ver    = tk.StringVar(value="")

        # Variables CADENA
        self.chain_doc_path  = tk.StringVar(value="")
        self.chain_file_path = tk.StringVar(value=DEFAULT_CHAIN)
        self.chain_priv_path = tk.StringVar(value="")
        self.chain_signer    = tk.StringVar(value="")

        self._build_ui()

    # ── UI ──────────────────────────────────────────────────────────────────────
    def _build_ui(self):
        hdr = tk.Frame(self, bg=BG, pady=20)
        hdr.pack(fill="x")
        tk.Label(hdr, text="Firma Digital RSA", font=("Courier New", 22, "bold"),
                 bg=BG, fg=ACCENT).pack()
        tk.Label(hdr, text="SHA-256  ·  2048 bits  ·  PSS padding  ·  Cadena de Custodia",
                 font=("Courier New", 9), bg=BG, fg=SUBTEXT).pack(pady=(2, 0))

        tab_bar = tk.Frame(self, bg=BG)
        tab_bar.pack(fill="x", padx=30)

        self.tab_content = tk.Frame(self, bg=BG)
        self.tab_content.pack(fill="both", expand=True, padx=30, pady=(0, 24))

        self.btn_tab_sign    = self._tab_btn(tab_bar, "FIRMAR",    lambda: self._show_tab("sign"))
        self.btn_tab_ver     = self._tab_btn(tab_bar, "VERIFICAR", lambda: self._show_tab("verify"))
        self.btn_tab_chain   = self._tab_btn(tab_bar, "CADENA",    lambda: self._show_tab("chain"))
        self.btn_tab_history = self._tab_btn(tab_bar, "HISTORIAL", lambda: self._show_tab("history"))

        self.btn_tab_sign.pack(side="left", padx=(0, 4))
        self.btn_tab_ver.pack(side="left", padx=(0, 4))
        self.btn_tab_chain.pack(side="left", padx=(0, 4))
        self.btn_tab_history.pack(side="left")

        self._build_sign_tab()
        self._build_verify_tab()
        self._build_chain_tab()
        self._build_history_tab()
        self._show_tab("sign")

    def _tab_btn(self, parent, text, cmd):
        return tk.Button(parent, text=text, command=cmd,
                         font=("Courier New", 10, "bold"),
                         bg=PANEL, fg=SUBTEXT, relief="flat",
                         padx=20, pady=10, cursor="hand2",
                         activebackground=ACCENT, activeforeground="white")

    def _show_tab(self, tab):
        self.frame_sign.pack_forget()
        self.frame_verify.pack_forget()
        self.frame_chain.pack_forget()
        self.frame_history.pack_forget()

        for btn in [self.btn_tab_sign, self.btn_tab_ver,
                    self.btn_tab_chain, self.btn_tab_history]:
            btn.config(bg=PANEL, fg=SUBTEXT)

        if tab == "sign":
            self.frame_sign.pack(fill="both", expand=True)
            self.btn_tab_sign.config(bg=ACCENT, fg="white")
        elif tab == "verify":
            self.frame_verify.pack(fill="both", expand=True)
            self.btn_tab_ver.config(bg=ACCENT, fg="white")
        elif tab == "chain":
            self.frame_chain.pack(fill="both", expand=True)
            self.btn_tab_chain.config(bg=ACCENT, fg="white")
            self._refresh_chain_cards()
        elif tab == "history":
            self.frame_history.pack(fill="both", expand=True)
            self.btn_tab_history.config(bg=ACCENT, fg="white")
            self._refresh_history()

    # ────────────────────────────────────────────────────────────────────────────
    # TAB FIRMAR  (sin cambios respecto al original)
    # ────────────────────────────────────────────────────────────────────────────
    def _build_sign_tab(self):
        self.frame_sign = tk.Frame(self.tab_content, bg=BG)

        tk.Label(self.frame_sign, text="DOCUMENTO A FIRMAR",
                 font=("Courier New", 9, "bold"), bg=BG, fg=SUBTEXT).pack(anchor="w", pady=(20, 4))
        self._drop_zone(self.frame_sign, "Clic para seleccionar el archivo a firmar",
                        self._pick_doc).pack(fill="x")
        tk.Label(self.frame_sign, textvariable=self.doc_path,
                 font=("Courier New", 9), bg=BG, fg=ACCENT2, wraplength=600).pack(anchor="w", pady=(4, 0))

        tk.Label(self.frame_sign, text="LLAVE PRIVADA (opcional)",
                 font=("Courier New", 9, "bold"), bg=BG, fg=SUBTEXT).pack(anchor="w", pady=(16, 4))
        row = tk.Frame(self.frame_sign, bg=BG)
        row.pack(fill="x")
        self._btn(row, "Cargar private_key.pem", self._pick_privkey).pack(side="left")
        self._btn(row, "Generar nueva", self._clear_privkey, color=BORDER).pack(side="left", padx=(8, 0))
        tk.Label(self.frame_sign, textvariable=self.privkey_path,
                 font=("Courier New", 9), bg=BG, fg=WARNING, wraplength=600).pack(anchor="w", pady=(4, 0))

        tk.Frame(self.frame_sign, bg=BORDER, height=1).pack(fill="x", pady=20)
        self._btn(self.frame_sign, " FIRMAR DOCUMENTO", self._do_sign,
                  color=ACCENT, big=True).pack(fill="x")
        self.log_sign = self._log_box(self.frame_sign)

    def _pick_doc(self, event=None):
        path = filedialog.askopenfilename(title="Selecciona el documento a firmar")
        if path:
            self.doc_path.set(path)
            self._log(self.log_sign, f"📄 Documento seleccionado: {os.path.basename(path)}", ACCENT2)

    def _pick_privkey(self):
        path = filedialog.askopenfilename(title="Selecciona tu llave privada",
                                          filetypes=[("PEM", "*.pem"), ("Todos", "*.*")])
        if path:
            self.privkey_path.set(path)
            self._log(self.log_sign, f"🔑 Llave privada seleccionada: {os.path.basename(path)}", WARNING)

    def _clear_privkey(self):
        self.privkey_path.set("")
        self._log(self.log_sign, "Se generará una llave privada nueva al firmar.", SUBTEXT)

    def _do_sign(self):
        doc = self.doc_path.get()
        if not doc:
            messagebox.showwarning("Falta archivo", "Primero selecciona un documento.")
            return
        self._log(self.log_sign, "─" * 40, BORDER)
        self._log(self.log_sign, "Iniciando proceso de firma...", TEXT)

        privkey_file = self.privkey_path.get()
        if privkey_file:
            pwd = simpledialog.askstring("Contraseña", "Contraseña de la llave privada:", show="*")
            if pwd is None:
                return
            try:
                private_key = load_private_key(privkey_file, password=pwd)
                self._log(self.log_sign, "✔ Llave privada cargada.", SUCCESS)
            except Exception as e:
                self._log(self.log_sign, f"✘ Error al cargar llave: {e}", ERROR)
                return
        else:
            private_key, _ = generate_keys()
            self._log(self.log_sign, "✔ Par de llaves RSA 2048-bit generado.", SUCCESS)
            guardar = messagebox.askyesno("Guardar llave privada",
                                          "¿Deseas guardar la llave privada para reutilizarla?\n"
                                          "(recomendado si firmarás más documentos con la misma identidad)")
            if guardar:
                pwd = simpledialog.askstring("Contraseña", "Crea una contraseña para protegerla:", show="*")
                if pwd:
                    dest = filedialog.asksaveasfilename(defaultextension=".pem",
                                                        initialfile="private_key.pem",
                                                        filetypes=[("PEM", "*.pem")])
                    if dest:
                        save_private_key(private_key, filename=dest, password=pwd)
                        self._log(self.log_sign, f"✔ Llave privada guardada: {os.path.basename(dest)}", SUCCESS)

        public_key = private_key.public_key()
        folder     = os.path.dirname(doc)
        pub_path   = os.path.join(folder, "public_key.pem")
        save_public_key(public_key, pub_path)
        self._log(self.log_sign, "✔ Llave pública guardada: public_key.pem", SUCCESS)

        try:
            signature = sign_file(private_key, doc)
            sig_path  = os.path.join(folder, "signature.bin")
            save_signature(signature, sig_path)
            self._log(self.log_sign, f"✔ Firma generada: signature.bin ({len(signature)} bytes)", SUCCESS)
            self._log(self.log_sign, "─" * 40, BORDER)
            self._log(self.log_sign, "DOCUMENTO FIRMADO EXITOSAMENTE", SUCCESS)
            self._log(self.log_sign, f"   Archivos guardados en:\n   {folder}", SUBTEXT)
        except Exception as e:
            self._log(self.log_sign, f"✘ Error al firmar: {e}", ERROR)

    # ────────────────────────────────────────────────────────────────────────────
    # TAB VERIFICAR  (sin cambios respecto al original)
    # ────────────────────────────────────────────────────────────────────────────
    def _build_verify_tab(self):
        self.frame_verify = tk.Frame(self.tab_content, bg=BG)

        for label, var, pick in [
            ("LLAVE PÚBLICA (.pem)",  self.pubkey_ver, self._pick_pubkey),
            ("FIRMA (.bin)",          self.sig_ver,    self._pick_sig),
            ("DOCUMENTO ORIGINAL",    self.doc_ver,    self._pick_doc_ver),
        ]:
            tk.Label(self.frame_verify, text=label,
                     font=("Courier New", 9, "bold"), bg=BG, fg=SUBTEXT).pack(anchor="w", pady=(16, 4))
            self._drop_zone(self.frame_verify, "Clic para seleccionar", pick).pack(fill="x")
            tk.Label(self.frame_verify, textvariable=var,
                     font=("Courier New", 9), bg=BG, fg=ACCENT2, wraplength=600).pack(anchor="w", pady=(4, 0))

        tk.Frame(self.frame_verify, bg=BORDER, height=1).pack(fill="x", pady=20)
        self._btn(self.frame_verify, "VERIFICAR FIRMA", self._do_verify,
                  color=ACCENT2, big=True).pack(fill="x")
        self.log_verify = self._log_box(self.frame_verify)

    def _pick_pubkey(self, e=None):
        p = filedialog.askopenfilename(filetypes=[("PEM", "*.pem"), ("Todos", "*.*")])
        if p:
            self.pubkey_ver.set(p)
            self._log(self.log_verify, f" Llave pública: {os.path.basename(p)}", ACCENT2)

    def _pick_sig(self, e=None):
        p = filedialog.askopenfilename(filetypes=[("BIN", "*.bin"), ("Todos", "*.*")])
        if p:
            self.sig_ver.set(p)
            self._log(self.log_verify, f"Firma: {os.path.basename(p)}", ACCENT2)

    def _pick_doc_ver(self, e=None):
        p = filedialog.askopenfilename()
        if p:
            self.doc_ver.set(p)
            self._log(self.log_verify, f"Documento: {os.path.basename(p)}", ACCENT2)

    def _do_verify(self):
        pub = self.pubkey_ver.get()
        sig = self.sig_ver.get()
        doc = self.doc_ver.get()
        if not all([pub, sig, doc]):
            messagebox.showwarning("Faltan archivos", "Selecciona los 3 archivos: llave pública, firma y documento.")
            return
        self._log(self.log_verify, "─" * 40, BORDER)
        self._log(self.log_verify, "Verificando firma digital...", TEXT)
        try:
            result = verify_file(pub, sig, doc)
            self._log(self.log_verify, "─" * 40, BORDER)
            if result:
                self._log(self.log_verify, " signature verifies: TRUE", SUCCESS)
                self._log(self.log_verify, "   El documento es auténtico e íntegro.", SUBTEXT)
            else:
                self._log(self.log_verify, " signature verifies: FALSE", ERROR)
                self._log(self.log_verify, "   El documento fue alterado o la firma no corresponde.", SUBTEXT)
        except Exception as e:
            self._log(self.log_verify, f"✘ Error: {e}", ERROR)

    # ────────────────────────────────────────────────────────────────────────────
    # TAB CADENA  (nueva)
    # ────────────────────────────────────────────────────────────────────────────
    def _build_chain_tab(self):
        self.frame_chain = tk.Frame(self.tab_content, bg=BG)

        # ── Sección: agregar eslabón ────────────────────────────────────────────
        tk.Label(self.frame_chain, text="AGREGAR FIRMANTE A LA CADENA",
                 font=("Courier New", 9, "bold"), bg=BG, fg=SUBTEXT).pack(anchor="w", pady=(16, 4))

        row_doc = tk.Frame(self.frame_chain, bg=BG)
        row_doc.pack(fill="x", pady=(0, 4))
        self._drop_zone(row_doc, "Clic para seleccionar documento",
                        self._chain_pick_doc).pack(fill="x")
        tk.Label(self.frame_chain, textvariable=self.chain_doc_path,
                 font=("Courier New", 9), bg=BG, fg=ACCENT2, wraplength=600).pack(anchor="w")

        # Nombre del firmante + llave privada
        row_info = tk.Frame(self.frame_chain, bg=BG)
        row_info.pack(fill="x", pady=(10, 0))

        tk.Label(row_info, text="Nombre del firmante:",
                 font=("Courier New", 9), bg=BG, fg=SUBTEXT).pack(side="left")
        tk.Entry(row_info, textvariable=self.chain_signer,
                 font=("Courier New", 10), bg=PANEL, fg=TEXT,
                 insertbackground=TEXT, relief="flat", width=24).pack(side="left", padx=(8, 16))
        self._btn(row_info, "Llave .pem", self._chain_pick_priv, color=BORDER).pack(side="left")

        tk.Label(self.frame_chain, textvariable=self.chain_priv_path,
                 font=("Courier New", 8), bg=BG, fg=WARNING, wraplength=600).pack(anchor="w", pady=(2, 0))

        # Archivo de cadena
        row_chain_file = tk.Frame(self.frame_chain, bg=BG)
        row_chain_file.pack(fill="x", pady=(8, 0))
        tk.Label(row_chain_file, text="Archivo de cadena:",
                 font=("Courier New", 9), bg=BG, fg=SUBTEXT).pack(side="left")
        tk.Entry(row_chain_file, textvariable=self.chain_file_path,
                 font=("Courier New", 9), bg=PANEL, fg=TEXT,
                 insertbackground=TEXT, relief="flat", width=30).pack(side="left", padx=(8, 8))
        self._btn(row_chain_file, "Examinar", self._chain_pick_file, color=BORDER).pack(side="left")

        # Botones de acción
        btn_row = tk.Frame(self.frame_chain, bg=BG)
        btn_row.pack(fill="x", pady=(12, 0))
        self._btn(btn_row, "＋ FIRMAR Y AÑADIR",  self._chain_do_sign,   color=ACCENT,  big=True).pack(side="left", fill="x", expand=True)
        tk.Frame(btn_row, bg=BG, width=8).pack(side="left")
        self._btn(btn_row, "🔍 VERIFICAR CADENA", self._chain_do_verify, color=ACCENT2, big=True).pack(side="left", fill="x", expand=True)

        # ── Separador ──────────────────────────────────────────────────────────
        tk.Frame(self.frame_chain, bg=BORDER, height=1).pack(fill="x", pady=(14, 8))

        tk.Label(self.frame_chain, text="ESLABONES EN LA CADENA",
                 font=("Courier New", 9, "bold"), bg=BG, fg=SUBTEXT).pack(anchor="w", pady=(0, 6))

        # ── Panel de tarjetas de firmantes (scrollable) ─────────────────────────
        wrapper = tk.Frame(self.frame_chain, bg=PANEL,
                           highlightthickness=1, highlightbackground=BORDER)
        wrapper.pack(fill="both", expand=True)

        canvas = tk.Canvas(wrapper, bg=PANEL, highlightthickness=0, bd=0)
        scrollbar = tk.Scrollbar(wrapper, orient="vertical", command=canvas.yview)
        self.cards_frame = tk.Frame(canvas, bg=PANEL)

        self.cards_frame.bind("<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        canvas.create_window((0, 0), window=self.cards_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Permitir scroll con rueda del ratón
        canvas.bind_all("<MouseWheel>",
            lambda e: canvas.yview_scroll(int(-1 * (e.delta / 120)), "units"))

    # ── Handlers de la pestaña CADENA ──────────────────────────────────────────

    def _chain_pick_doc(self, event=None):
        p = filedialog.askopenfilename(title="Selecciona el documento para la cadena")
        if p:
            self.chain_doc_path.set(p)

    def _chain_pick_priv(self):
        p = filedialog.askopenfilename(filetypes=[("PEM", "*.pem"), ("Todos", "*.*")])
        if p:
            self.chain_priv_path.set(p)

    def _chain_pick_file(self):
        p = filedialog.asksaveasfilename(defaultextension=".json",
                                          initialfile="chain.json",
                                          filetypes=[("JSON", "*.json"), ("Todos", "*.*")])
        if p:
            self.chain_file_path.set(p)

    def _chain_do_sign(self):
        doc    = self.chain_doc_path.get()
        signer = self.chain_signer.get().strip()
        chain  = self.chain_file_path.get().strip()

        if not doc:
            messagebox.showwarning("Falta documento", "Selecciona el documento a firmar.")
            return
        if not signer:
            messagebox.showwarning("Falta nombre", "Ingresa el nombre del firmante.")
            return

        # ── Si la cadena aún no existe, preguntar dónde guardarla ──────────────
        if not chain or not os.path.exists(chain):
            messagebox.showinfo(
                "Nueva cadena de custodia",
                "Esta es la primera firma de la cadena.\n\n"
                "Elige dónde guardar el archivo de registro (chain.json).\n"
                "Todos los firmantes posteriores se añadirán a ese mismo archivo."
            )
            chain = filedialog.asksaveasfilename(
                title="Guardar cadena de custodia como...",
                defaultextension=".json",
                initialfile=f"cadena_{os.path.basename(doc).rsplit('.', 1)[0]}.json",
                filetypes=[("JSON", "*.json"), ("Todos", "*.*")]
            )
            if not chain:
                return   # el usuario canceló
            self.chain_file_path.set(chain)
            # Sincronizar también el campo de historial
            self.hist_chain_path.set(chain)

        # ── Llave privada: cargar o generar ────────────────────────────────────
        private_key = None
        priv_path   = self.chain_priv_path.get()
        if priv_path:
            pwd = simpledialog.askstring(
                "Contraseña", f"Contraseña para {os.path.basename(priv_path)}:", show="*")
            if pwd is None:
                return
            try:
                private_key = load_private_key(priv_path, password=pwd)
            except Exception as e:
                messagebox.showerror("Error", f"No se pudo cargar la llave privada:\n{e}")
                return
        else:
            private_key, _ = generate_keys()
            if messagebox.askyesno(
                "Guardar llave privada",
                f"Se generó una nueva llave para '{signer}'.\n\n"
                "¿Deseas guardarla?\n"
                "(Necesaria si esta persona quiere firmar de nuevo con la misma identidad)"
            ):
                pwd = simpledialog.askstring(
                    "Contraseña", "Crea una contraseña para proteger la llave:", show="*")
                dest = filedialog.asksaveasfilename(
                    title="Guardar llave privada como...",
                    defaultextension=".pem",
                    initialfile=f"private_{signer.replace(' ', '_')}.pem",
                    filetypes=[("PEM", "*.pem")]
                )
                if dest and pwd:
                    save_private_key(private_key, filename=dest, password=pwd)

        # ── Agregar eslabón ────────────────────────────────────────────────────
        try:
            link = add_to_chain(doc, signer, private_key=private_key, chain_path=chain)
            messagebox.showinfo(
                "Eslabón añadido",
                f"✓ Eslabón #{link['index']} agregado a la cadena\n\n"
                f"Firmante  : {link['signer']}\n"
                f"Timestamp : {link['timestamp']}\n"
                f"Blk hash  : {link['block_hash'][:24]}...\n\n"
                f"Cadena guardada en:\n{chain}"
            )
            self._refresh_chain_cards()
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo agregar el eslabón:\n{e}")

    def _chain_do_verify(self):
        doc   = self.chain_doc_path.get()
        chain = self.chain_file_path.get().strip() or DEFAULT_CHAIN

        if not doc:
            messagebox.showwarning("Falta documento", "Selecciona el documento a verificar.")
            return

        try:
            result = verify_chain(doc, chain)
            self._render_chain_results(result)
        except Exception as e:
            messagebox.showerror("Error", f"Error al verificar cadena:\n{e}")

    # ── Tarjetas de eslabones ───────────────────────────────────────────────────

    def _refresh_chain_cards(self):
        """Recarga las tarjetas de eslabones desde el archivo de cadena actual."""
        chain_path = self.chain_file_path.get().strip() or DEFAULT_CHAIN
        chain      = load_chain(chain_path)
        self._render_chain_cards(chain, results=None)

    def _render_chain_results(self, verification: dict):
        """Muestra las tarjetas con el resultado de la verificación."""
        chain_path = self.chain_file_path.get().strip() or DEFAULT_CHAIN
        chain      = load_chain(chain_path)
        self._render_chain_cards(chain, results=verification["results"])

        # Mostrar resumen
        if verification["chain_ok"]:
            messagebox.showinfo("Cadena verificada ✓", verification["summary"])
        else:
            messagebox.showerror("Cadena comprometida ✗", verification["summary"])

    def _render_chain_cards(self, chain: list, results: list | None):
        """Dibuja las tarjetas de firmantes en el panel scrollable."""
        # Limpiar tarjetas existentes
        for w in self.cards_frame.winfo_children():
            w.destroy()

        if not chain:
            tk.Label(self.cards_frame, text="  La cadena está vacía.",
                     font=("Courier New", 9), bg=PANEL, fg=SUBTEXT,
                     pady=16).pack(anchor="w", padx=12)
            return

        results_by_idx = {}
        if results:
            results_by_idx = {r["index"]: r for r in results}

        for link in chain:
            idx = link["index"]
            res = results_by_idx.get(idx)

            if res is None:
                card_bg = PANEL
                status_icon  = "·"
                status_color = SUBTEXT
            elif res["ok"]:
                card_bg = CARD_OK
                status_icon  = "✓"
                status_color = SUCCESS
            else:
                card_bg = CARD_ERR
                status_icon  = "✗"
                status_color = ERROR

            # ── Tarjeta ──────────────────────────────────────────────────────────
            card = tk.Frame(self.cards_frame, bg=card_bg,
                            highlightthickness=1,
                            highlightbackground=BORDER if res is None else
                                               (SUCCESS if (res and res["ok"]) else ERROR))
            card.pack(fill="x", padx=8, pady=4)

            # Cabecera de la tarjeta
            hdr = tk.Frame(card, bg=card_bg)
            hdr.pack(fill="x", padx=10, pady=(8, 2))

            tk.Label(hdr, text=f"#{idx}", font=("Courier New", 12, "bold"),
                     bg=card_bg, fg=GOLD).pack(side="left")
            tk.Label(hdr, text=f"  {link['signer']}",
                     font=("Courier New", 11, "bold"),
                     bg=card_bg, fg=TEXT).pack(side="left")
            tk.Label(hdr, text=status_icon,
                     font=("Courier New", 14, "bold"),
                     bg=card_bg, fg=status_color).pack(side="right")

            # Detalles
            details = tk.Frame(card, bg=card_bg)
            details.pack(fill="x", padx=14, pady=(2, 8))

            tk.Label(details,
                     text=f"🕐 {link['timestamp']}   📄 {link['doc_name']}",
                     font=("Courier New", 8), bg=card_bg, fg=SUBTEXT,
                     anchor="w").pack(fill="x")
            tk.Label(details,
                     text=f"blk: {link['block_hash'][:32]}...",
                     font=("Courier New", 8), bg=card_bg, fg=SUBTEXT,
                     anchor="w").pack(fill="x")

            # Si hay diagnóstico de error, mostrarlo
            if res and not res["ok"]:
                for detail in res["details"]:
                    tk.Label(details, text=detail,
                             font=("Courier New", 8), bg=card_bg, fg=ERROR,
                             wraplength=580, justify="left", anchor="w").pack(fill="x", pady=(2, 0))

            # Conector visual entre eslabones (excepto el último)
            if idx < len(chain) - 1:
                tk.Label(self.cards_frame, text="  │",
                         font=("Courier New", 9), bg=PANEL, fg=BORDER).pack(anchor="w", padx=16)

    # ────────────────────────────────────────────────────────────────────────────
    # TAB HISTORIAL  (nueva)
    # ────────────────────────────────────────────────────────────────────────────
    def _build_history_tab(self):
        self.frame_history = tk.Frame(self.tab_content, bg=BG)

        # ── Controles superiores ────────────────────────────────────────────────
        top = tk.Frame(self.frame_history, bg=BG)
        top.pack(fill="x", pady=(16, 0))

        tk.Label(top, text="Archivo de cadena:",
                 font=("Courier New", 9), bg=BG, fg=SUBTEXT).pack(side="left")

        self.hist_chain_path = tk.StringVar(value=DEFAULT_CHAIN)
        tk.Entry(top, textvariable=self.hist_chain_path,
                 font=("Courier New", 9), bg=PANEL, fg=TEXT,
                 insertbackground=TEXT, relief="flat", width=28).pack(side="left", padx=(8, 6))
        self._btn(top, "Examinar", self._hist_pick_chain, color=BORDER).pack(side="left", padx=(0, 10))
        self._btn(top, "Actualizar", self._refresh_history, color=ACCENT).pack(side="left")

        # ── Estadísticas rápidas ────────────────────────────────────────────────
        self.hist_stats_frame = tk.Frame(self.frame_history, bg=BG)
        self.hist_stats_frame.pack(fill="x", pady=(14, 0))

        # ── Separador ──────────────────────────────────────────────────────────
        tk.Frame(self.frame_history, bg=BORDER, height=1).pack(fill="x", pady=(12, 0))

        tk.Label(self.frame_history, text="LÍNEA DE TIEMPO DEL DOCUMENTO",
                 font=("Courier New", 9, "bold"), bg=BG, fg=SUBTEXT).pack(anchor="w", pady=(10, 6))

        # ── Timeline scrollable ────────────────────────────────────────────────
        wrapper = tk.Frame(self.frame_history, bg=PANEL,
                           highlightthickness=1, highlightbackground=BORDER)
        wrapper.pack(fill="both", expand=True)

        self.hist_canvas = tk.Canvas(wrapper, bg=PANEL, highlightthickness=0, bd=0)
        hist_scroll = tk.Scrollbar(wrapper, orient="vertical",
                                   command=self.hist_canvas.yview)
        self.hist_inner = tk.Frame(self.hist_canvas, bg=PANEL)

        self.hist_inner.bind("<Configure>",
            lambda e: self.hist_canvas.configure(
                scrollregion=self.hist_canvas.bbox("all")))

        self.hist_canvas.create_window((0, 0), window=self.hist_inner, anchor="nw")
        self.hist_canvas.configure(yscrollcommand=hist_scroll.set)
        self.hist_canvas.pack(side="left", fill="both", expand=True)
        hist_scroll.pack(side="right", fill="y")

        self.hist_canvas.bind_all("<MouseWheel>",
            lambda e: self.hist_canvas.yview_scroll(
                int(-1 * (e.delta / 120)), "units"))

    # ── Helpers historial ───────────────────────────────────────────────────────

    def _hist_pick_chain(self):
        p = filedialog.askopenfilename(filetypes=[("JSON", "*.json"), ("Todos", "*.*")])
        if p:
            self.hist_chain_path.set(p)
            self._refresh_history()

    def _refresh_history(self):
        chain_path = self.hist_chain_path.get().strip() or DEFAULT_CHAIN
        chain      = load_chain(chain_path) if os.path.exists(chain_path) else []

        self._render_stats(chain)
        self._render_timeline(chain)

    def _render_stats(self, chain: list):
        """Dibuja las tarjetas de métricas rápidas."""
        for w in self.hist_stats_frame.winfo_children():
            w.destroy()

        total     = len(chain)
        firmantes = len({l["signer"] for l in chain})

        if total == 0:
            primera = "—"
            ultima  = "—"
            doc_ref = "—"
        else:
            primera = chain[0]["timestamp"].replace("T", " ").replace("Z", " UTC")
            ultima  = chain[-1]["timestamp"].replace("T", " ").replace("Z", " UTC")
            doc_ref = chain[-1]["doc_name"]

        stats = [
            ("ESLABONES",   str(total)),
            ("FIRMANTES",   str(firmantes)),
            ("DOCUMENTO",   doc_ref[:18] + "…" if len(doc_ref) > 18 else doc_ref),
            ("PRIMER FIRMA", primera[:16]),
            ("ÚLTIMA FIRMA", ultima[:16]),
        ]

        for label, value in stats:
            card = tk.Frame(self.hist_stats_frame, bg=PANEL,
                            highlightthickness=1, highlightbackground=BORDER)
            card.pack(side="left", fill="x", expand=True, padx=(0, 6))
            tk.Label(card, text=label, font=("Courier New", 7, "bold"),
                     bg=PANEL, fg=SUBTEXT, pady=4).pack()
            tk.Label(card, text=value, font=("Courier New", 10, "bold"),
                     bg=PANEL, fg=ACCENT2, pady=2).pack()

    def _render_timeline(self, chain: list):
        """Dibuja la línea de tiempo con un evento por eslabón."""
        for w in self.hist_inner.winfo_children():
            w.destroy()

        if not chain:
            tk.Label(self.hist_inner,
                     text="  No hay eslabones en esta cadena.",
                     font=("Courier New", 9), bg=PANEL, fg=SUBTEXT,
                     pady=20).pack(anchor="w", padx=16)
            return

        # Colores cíclicos para distinguir firmantes distintos
        PALETTE = [ACCENT, ACCENT2, WARNING, SUCCESS, "#58d6f5", "#f55878"]
        signer_colors: dict[str, str] = {}
        color_idx = 0

        for i, link in enumerate(chain):
            signer = link["signer"]
            if signer not in signer_colors:
                signer_colors[signer] = PALETTE[color_idx % len(PALETTE)]
                color_idx += 1
            dot_color = signer_colors[signer]

            is_last = (i == len(chain) - 1)

            # ── Fila de evento ──────────────────────────────────────────────────
            row = tk.Frame(self.hist_inner, bg=PANEL)
            row.pack(fill="x", padx=0, pady=0)

            # Columna izquierda: línea vertical + dot
            left = tk.Frame(row, bg=PANEL, width=40)
            left.pack(side="left", fill="y")
            left.pack_propagate(False)

            dot_canvas = tk.Canvas(left, bg=PANEL, width=40,
                                   height=72 if not is_last else 50,
                                   highlightthickness=0)
            dot_canvas.pack()

            # Línea vertical superior (no en el primero)
            if i > 0:
                dot_canvas.create_line(20, 0, 20, 26, fill=BORDER, width=2)
            # Dot del evento
            dot_canvas.create_oval(13, 26, 27, 40, fill=dot_color, outline=dot_color)
            # Línea vertical inferior (no en el último)
            if not is_last:
                dot_canvas.create_line(20, 40, 20, 72, fill=BORDER, width=2)

            # Columna derecha: contenido del evento
            content = tk.Frame(row, bg=PANEL)
            content.pack(side="left", fill="x", expand=True, pady=(20, 0), padx=(4, 12))

            # Cabecera: índice + firmante + timestamp
            hdr_row = tk.Frame(content, bg=PANEL)
            hdr_row.pack(fill="x")

            tk.Label(hdr_row, text=f"#{link['index']}",
                     font=("Courier New", 9, "bold"),
                     bg=PANEL, fg=GOLD).pack(side="left")

            tk.Label(hdr_row, text=f"  {signer}",
                     font=("Courier New", 10, "bold"),
                     bg=PANEL, fg=dot_color).pack(side="left")

            ts_fmt = link["timestamp"].replace("T", "  ").replace("Z", "  UTC")
            tk.Label(hdr_row, text=ts_fmt,
                     font=("Courier New", 8),
                     bg=PANEL, fg=SUBTEXT).pack(side="right")

            # Detalles secundarios
            detail_row = tk.Frame(content, bg=PANEL)
            detail_row.pack(fill="x", pady=(2, 0))

            doc_hash_short = link["doc_hash"][:12] + "…"
            blk_hash_short = link["block_hash"][:12] + "…"
            prev_short     = link["prev_hash"][:12] + "…"

            tk.Label(detail_row,
                     text=f"doc  {doc_hash_short}   blk  {blk_hash_short}   prev  {prev_short}",
                     font=("Courier New", 8),
                     bg=PANEL, fg=SUBTEXT).pack(anchor="w")

            # Badge del documento
            doc_badge = tk.Frame(content, bg=BORDER)
            doc_badge.pack(anchor="w", pady=(4, 0))
            tk.Label(doc_badge, text=f" {link['doc_name']} ",
                     font=("Courier New", 8),
                     bg=BORDER, fg=TEXT).pack()

            # Resaltar si el hash del doc cambió respecto al eslabón anterior
            if i > 0 and link["doc_hash"] != chain[i - 1]["doc_hash"]:
                change_frame = tk.Frame(content, bg="#2a1a10")
                change_frame.pack(fill="x", pady=(4, 0))
                tk.Label(change_frame,
                         text="  Documento modificado entre esta firma y la anterior",
                         font=("Courier New", 8),
                         bg="#2a1a10", fg=WARNING).pack(anchor="w", padx=6, pady=3)

            # Botón de detalle expandible
            detail_text = (
                f"Índice    : {link['index']}\n"
                f"Firmante  : {link['signer']}\n"
                f"Timestamp : {link['timestamp']}\n"
                f"Documento : {link['doc_name']}\n"
                f"Doc hash  : {link['doc_hash']}\n"
                f"Prev hash : {link['prev_hash']}\n"
                f"Blk hash  : {link['block_hash']}\n"
                f"Firma     : {link['signature'][:48]}…"
            )
            self._expandable(content, detail_text)

            # Separador ligero entre eventos (excepto el último)
            if not is_last:
                tk.Frame(self.hist_inner, bg=PANEL, height=2).pack(fill="x")

    def _expandable(self, parent, detail_text: str):
        """Mini acordeón: botón 'Ver detalle' que muestra/oculta el texto completo."""
        container = tk.Frame(parent, bg=PANEL)
        container.pack(anchor="w", pady=(4, 8))

        detail_visible = tk.BooleanVar(value=False)
        detail_box     = tk.Text(container, bg="#0f1117", fg=SUBTEXT,
                                  font=("Courier New", 8), relief="flat",
                                  padx=8, pady=6, height=9, width=72,
                                  state="disabled", wrap="none")

        def toggle():
            if detail_visible.get():
                detail_box.pack_forget()
                toggle_btn.config(text="▶  Ver detalle completo")
                detail_visible.set(False)
            else:
                detail_box.config(state="normal")
                detail_box.delete("1.0", "end")
                detail_box.insert("end", detail_text)
                detail_box.config(state="disabled")
                detail_box.pack(fill="x")
                toggle_btn.config(text="▼  Ocultar detalle")
                detail_visible.set(True)

        toggle_btn = tk.Button(container, text="▶  Ver detalle completo",
                               command=toggle,
                               font=("Courier New", 8), bg=PANEL, fg=SUBTEXT,
                               relief="flat", cursor="hand2", pady=0, padx=0,
                               activebackground=PANEL, activeforeground=ACCENT2)
        toggle_btn.pack(anchor="w")

    # ── COMPONENTES REUTILIZABLES (sin cambios) ──────────────────────────────────
    def _drop_zone(self, parent, text, cmd):
        frame = tk.Frame(parent, bg=PANEL, relief="flat", bd=0,
                         highlightthickness=1, highlightbackground=BORDER, cursor="hand2")
        lbl = tk.Label(frame, text=text, font=("Courier New", 10), bg=PANEL, fg=SUBTEXT, pady=18)
        lbl.pack(expand=True)
        frame.bind("<Button-1>", cmd)
        lbl.bind("<Button-1>", cmd)
        frame.bind("<Enter>", lambda e: frame.config(highlightbackground=ACCENT))
        frame.bind("<Leave>", lambda e: frame.config(highlightbackground=BORDER))
        return frame

    def _btn(self, parent, text, cmd, color=PANEL, big=False):
        return tk.Button(parent, text=text, command=cmd,
                         font=("Courier New", 12 if big else 10, "bold"),
                         bg=color, fg="white", relief="flat",
                         padx=16, pady=14 if big else 8, cursor="hand2",
                         activebackground=ACCENT, activeforeground="white")

    def _log_box(self, parent):
        frame = tk.Frame(parent, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        frame.pack(fill="both", expand=True, pady=(12, 0))
        txt = tk.Text(frame, bg=PANEL, fg=TEXT, font=("Courier New", 9),
                      relief="flat", padx=12, pady=10, height=7,
                      state="disabled", wrap="word")
        txt.pack(fill="both", expand=True)
        for tag, color in [("success", SUCCESS), ("error", ERROR), ("warning", WARNING),
                            ("accent", ACCENT2), ("dim", SUBTEXT), ("border", BORDER), ("normal", TEXT)]:
            txt.tag_config(tag, foreground=color)
        return txt

    def _log(self, widget, msg, color=TEXT):
        tag_map = {SUCCESS: "success", ERROR: "error", WARNING: "warning",
                   ACCENT2: "accent", SUBTEXT: "dim", BORDER: "border", TEXT: "normal"}
        widget.config(state="normal")
        widget.insert("end", msg + "\n", tag_map.get(color, "normal"))
        widget.see("end")
        widget.config(state="disabled")


if __name__ == "__main__":
    App().mainloop()