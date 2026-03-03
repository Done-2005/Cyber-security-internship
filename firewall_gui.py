"""
Personal Firewall — Tkinter GUI
Dark industrial aesthetic with live packet monitoring.
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import time
from datetime import datetime

from firewall_engine import FirewallEngine, FirewallRule, SCAPY_AVAILABLE

# ── Palette ────────────────────────────────────────────────────────────────
BG       = "#0d1117"
BG2      = "#161b22"
BG3      = "#21262d"
BORDER   = "#30363d"
ACCENT   = "#58a6ff"
GREEN    = "#3fb950"
RED      = "#f85149"
YELLOW   = "#d29922"
PURPLE   = "#bc8cff"
FG       = "#e6edf3"
FG_DIM   = "#8b949e"
FONT_MON = ("Consolas", 10)
FONT_H1  = ("Segoe UI", 14, "bold")
FONT_H2  = ("Segoe UI", 11, "bold")
FONT_SM  = ("Segoe UI", 9)


# ── Helpers ────────────────────────────────────────────────────────────────
def action_color(action: str) -> str:
    if "BLOCK" in action: return RED
    if "SUSPICIOUS" in action: return YELLOW
    return GREEN


class Tooltip:
    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        widget.bind("<Enter>", self.show)
        widget.bind("<Leave>", self.hide)
        self.tw = None

    def show(self, _=None):
        x, y, *_ = self.widget.bbox("insert") if hasattr(self.widget, "bbox") else (0,0,0,0)
        x += self.widget.winfo_rootx() + 20
        y += self.widget.winfo_rooty() + 20
        self.tw = tk.Toplevel(self.widget)
        self.tw.wm_overrideredirect(True)
        self.tw.wm_geometry(f"+{x}+{y}")
        lbl = tk.Label(self.tw, text=self.text, background=BG3, foreground=FG,
                       relief="flat", font=FONT_SM, padx=6, pady=3, bd=1)
        lbl.pack()

    def hide(self, _=None):
        if self.tw:
            self.tw.destroy()
            self.tw = None


# ══════════════════════════════════════════════════════════════════════════
class FirewallGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.engine = FirewallEngine()
        self.engine.add_callback(self._on_packet)

        self._setup_window()
        self._build_ui()
        self._refresh_stats()

        # Auto-start engine
        self.engine.start()
        self._update_status("● RUNNING", GREEN)

    # ── Window setup ───────────────────────────────────────────────────────
    def _setup_window(self):
        self.root.title("PyFirewall — Personal Firewall")
        self.root.geometry("1100x720")
        self.root.minsize(900, 600)
        self.root.configure(bg=BG)
        self.root.option_add("*Font", FONT_SM)
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=FG, fieldbackground=BG2,
                        bordercolor=BORDER, troughcolor=BG2, selectbackground=ACCENT,
                        selectforeground=BG)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG2, foreground=FG_DIM,
                        padding=[14,6], borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", BG3)],
                  foreground=[("selected", FG)])
        style.configure("Treeview", background=BG2, foreground=FG,
                        fieldbackground=BG2, rowheight=24, borderwidth=0)
        style.configure("Treeview.Heading", background=BG3, foreground=FG_DIM,
                        relief="flat", borderwidth=0)
        style.map("Treeview", background=[("selected", "#1f3a5f")])
        style.configure("TScrollbar", background=BG3, troughcolor=BG2, borderwidth=0)
        style.configure("TCombobox", fieldbackground=BG2, background=BG2,
                        foreground=FG, arrowcolor=FG_DIM)

    # ── Top bar ────────────────────────────────────────────────────────────
    def _build_ui(self):
        # Header
        hdr = tk.Frame(self.root, bg=BG2, height=56)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)

        tk.Label(hdr, text="🛡 PyFirewall", bg=BG2, fg=FG,
                 font=("Segoe UI", 16, "bold")).pack(side="left", padx=18, pady=12)

        # Status badge
        self.status_var = tk.StringVar(value="● STOPPED")
        self.status_lbl = tk.Label(hdr, textvariable=self.status_var,
                                   bg=BG2, fg=RED, font=("Consolas", 10, "bold"))
        self.status_lbl.pack(side="left", padx=6)

        # scapy badge
        mode = "LIVE MODE" if SCAPY_AVAILABLE else "SIMULATION MODE"
        mode_color = GREEN if SCAPY_AVAILABLE else YELLOW
        tk.Label(hdr, text=mode, bg=BG2, fg=mode_color,
                 font=("Consolas", 9)).pack(side="left", padx=12)

        # Buttons
        btn_frame = tk.Frame(hdr, bg=BG2)
        btn_frame.pack(side="right", padx=12)
        self._btn(btn_frame, "▶  Start",  self._start,  GREEN).pack(side="left", padx=4)
        self._btn(btn_frame, "■  Stop",   self._stop,   RED).pack(side="left", padx=4)
        self._btn(btn_frame, "⬇  Export", self._export, ACCENT).pack(side="left", padx=4)

        # Stats bar
        self.stats_frame = tk.Frame(self.root, bg=BG3, height=48)
        self.stats_frame.pack(fill="x")
        self.stats_frame.pack_propagate(False)
        self.stat_labels = {}
        for key, color, icon in [
            ("total",      FG,     "📦 Total"),
            ("allowed",    GREEN,  "✓ Allowed"),
            ("blocked",    RED,    "✗ Blocked"),
            ("suspicious", YELLOW, "⚠ Suspicious"),
        ]:
            f = tk.Frame(self.stats_frame, bg=BG3)
            f.pack(side="left", padx=24, pady=8)
            tk.Label(f, text=icon, bg=BG3, fg=FG_DIM, font=FONT_SM).pack(side="left")
            lbl = tk.Label(f, text="0", bg=BG3, fg=color,
                           font=("Consolas", 14, "bold"), width=6)
            lbl.pack(side="left", padx=(4,0))
            self.stat_labels[key] = lbl

        # Notebook
        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=0, pady=0)

        self.tab_live  = tk.Frame(nb, bg=BG)
        self.tab_rules = tk.Frame(nb, bg=BG)
        self.tab_logs  = tk.Frame(nb, bg=BG)
        self.tab_tools = tk.Frame(nb, bg=BG)

        nb.add(self.tab_live,  text="  📡 Live Monitor  ")
        nb.add(self.tab_rules, text="  📋 Rules  ")
        nb.add(self.tab_logs,  text="  📁 Log History  ")
        nb.add(self.tab_tools, text="  🔧 Tools  ")

        self._build_live_tab()
        self._build_rules_tab()
        self._build_logs_tab()
        self._build_tools_tab()

    # ── Button helper ──────────────────────────────────────────────────────
    def _btn(self, parent, text, cmd, color=ACCENT, **kw):
        return tk.Button(parent, text=text, command=cmd,
                         bg=BG3, fg=color, activebackground=BORDER,
                         activeforeground=color, relief="flat", cursor="hand2",
                         font=("Segoe UI", 9, "bold"), padx=10, pady=4,
                         highlightthickness=1, highlightbackground=BORDER, **kw)

    def _entry(self, parent, textvariable=None, width=16, **kw):
        return tk.Entry(parent, textvariable=textvariable, width=width,
                        bg=BG2, fg=FG, insertbackground=FG, relief="flat",
                        highlightthickness=1, highlightbackground=BORDER,
                        highlightcolor=ACCENT, font=FONT_MON, **kw)

    # ── Live Monitor tab ───────────────────────────────────────────────────
    def _build_live_tab(self):
        cols = ("Time","Action","Proto","Src IP","Src Port","Dst IP","Dst Port","Rule","Flags","Size")
        frame = tk.Frame(self.tab_live, bg=BG)
        frame.pack(fill="both", expand=True, padx=8, pady=8)

        # Filter bar
        fbar = tk.Frame(frame, bg=BG2, padx=8, pady=6)
        fbar.pack(fill="x", pady=(0,4))
        tk.Label(fbar, text="Filter:", bg=BG2, fg=FG_DIM, font=FONT_SM).pack(side="left")
        self.live_filter = tk.StringVar()
        self.live_filter.trace_add("write", lambda *_: self._apply_live_filter())
        self._entry(fbar, textvariable=self.live_filter, width=24).pack(side="left", padx=6)

        self.live_action_filter = tk.StringVar(value="ALL")
        cb = ttk.Combobox(fbar, textvariable=self.live_action_filter, width=12,
                          values=["ALL","ALLOWED","BLOCKED","SUSPICIOUS"], state="readonly")
        cb.pack(side="left", padx=4)
        cb.bind("<<ComboboxSelected>>", lambda _: self._apply_live_filter())

        self.live_pause = tk.BooleanVar(value=False)
        tk.Checkbutton(fbar, text="Pause", variable=self.live_pause,
                       bg=BG2, fg=FG_DIM, selectcolor=BG3,
                       activebackground=BG2, font=FONT_SM).pack(side="left", padx=8)

        self._btn(fbar, "Clear", self._clear_live, RED).pack(side="right")

        # Tree
        tree_frame = tk.Frame(frame, bg=BG)
        tree_frame.pack(fill="both", expand=True)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical")
        self.live_tree = ttk.Treeview(tree_frame, columns=cols, show="headings",
                                      yscrollcommand=vsb.set, selectmode="browse")
        vsb.config(command=self.live_tree.yview)
        vsb.pack(side="right", fill="y")
        self.live_tree.pack(fill="both", expand=True)

        widths = [72, 90, 56, 130, 70, 130, 70, 140, 56, 56]
        for col, w in zip(cols, widths):
            self.live_tree.heading(col, text=col)
            self.live_tree.column(col, width=w, minwidth=40, anchor="center")

        self.live_tree.tag_configure("ALLOWED",    foreground=GREEN)
        self.live_tree.tag_configure("BLOCKED",    foreground=RED)
        self.live_tree.tag_configure("SUSPICIOUS", foreground=YELLOW)

        self._live_buffer = []
        self._live_lock = threading.Lock()

    # ── Rules tab ─────────────────────────────────────────────────────────
    def _build_rules_tab(self):
        left = tk.Frame(self.tab_rules, bg=BG, width=560)
        left.pack(side="left", fill="both", expand=True, padx=(8,4), pady=8)
        right = tk.Frame(self.tab_rules, bg=BG2, width=300)
        right.pack(side="right", fill="y", padx=(4,8), pady=8)

        # Rules tree
        tk.Label(left, text="Active Rules", bg=BG, fg=FG, font=FONT_H2).pack(anchor="w", pady=(0,6))
        cols = ("ID","Name","Action","Dir","Proto","Src IP","Dst Port","Enabled","Hits")
        tree_frame = tk.Frame(left, bg=BG)
        tree_frame.pack(fill="both", expand=True)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical")
        self.rules_tree = ttk.Treeview(tree_frame, columns=cols, show="headings",
                                       yscrollcommand=vsb.set, selectmode="browse")
        vsb.config(command=self.rules_tree.yview)
        vsb.pack(side="right", fill="y")
        self.rules_tree.pack(fill="both", expand=True)

        widths = [32,160,70,44,50,110,80,60,40]
        for col, w in zip(cols, widths):
            self.rules_tree.heading(col, text=col, command=lambda c=col: None)
            self.rules_tree.column(col, width=w, minwidth=30, anchor="center")

        self.rules_tree.tag_configure("BLOCK", foreground=RED)
        self.rules_tree.tag_configure("ALLOW", foreground=GREEN)
        self.rules_tree.tag_configure("disabled", foreground=FG_DIM)

        # Actions
        btn_row = tk.Frame(left, bg=BG)
        btn_row.pack(fill="x", pady=(6,0))
        self._btn(btn_row, "Toggle Enable", self._toggle_rule, YELLOW).pack(side="left", padx=2)
        self._btn(btn_row, "Delete Rule",   self._delete_rule, RED).pack(side="left", padx=2)

        # Add rule form
        tk.Label(right, text="Add New Rule", bg=BG2, fg=FG, font=FONT_H2).pack(pady=(12,8))

        self.rule_vars = {}
        fields = [
            ("name",     "Rule Name",   "Block Telnet"),
            ("action",   "Action",      None),
            ("direction","Direction",   None),
            ("protocol", "Protocol",    None),
            ("src_ip",   "Src IP",      "*"),
            ("dst_ip",   "Dst IP",      "*"),
            ("src_port", "Src Port",    "*"),
            ("dst_port", "Dst Port",    "23"),
            ("description","Description",""),
        ]
        combos = {
            "action":    ["ALLOW","BLOCK"],
            "direction": ["IN","OUT","BOTH"],
            "protocol":  ["TCP","UDP","ICMP","ANY"],
        }
        for key, label, default in fields:
            row = tk.Frame(right, bg=BG2)
            row.pack(fill="x", padx=12, pady=2)
            tk.Label(row, text=label, bg=BG2, fg=FG_DIM,
                     font=FONT_SM, width=12, anchor="w").pack(side="left")
            if key in combos:
                var = tk.StringVar(value=combos[key][0])
                self.rule_vars[key] = var
                ttk.Combobox(row, textvariable=var, values=combos[key],
                             state="readonly", width=14).pack(side="left")
            else:
                var = tk.StringVar(value=default or "")
                self.rule_vars[key] = var
                self._entry(row, textvariable=var, width=16).pack(side="left")

        self._btn(right, "➕  Add Rule", self._add_rule, GREEN).pack(pady=12)
        self._refresh_rules()

    # ── Log History tab ───────────────────────────────────────────────────
    def _build_logs_tab(self):
        frame = tk.Frame(self.tab_logs, bg=BG)
        frame.pack(fill="both", expand=True, padx=8, pady=8)

        tk.Label(frame, text="Packet Log History  (last 1000 entries)",
                 bg=BG, fg=FG, font=FONT_H2).pack(anchor="w", pady=(0,6))

        cols = ("Time","Action","Proto","Src IP","Src Port","Dst IP","Dst Port","Rule")
        tree_frame = tk.Frame(frame, bg=BG)
        tree_frame.pack(fill="both", expand=True)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical")
        self.log_tree = ttk.Treeview(tree_frame, columns=cols, show="headings",
                                     yscrollcommand=vsb.set, selectmode="browse")
        vsb.config(command=self.log_tree.yview)
        vsb.pack(side="right", fill="y")
        self.log_tree.pack(fill="both", expand=True)

        for col in cols:
            self.log_tree.heading(col, text=col)
            self.log_tree.column(col, width=120, minwidth=60, anchor="center")

        self.log_tree.tag_configure("ALLOWED",    foreground=GREEN)
        self.log_tree.tag_configure("BLOCKED",    foreground=RED)
        self.log_tree.tag_configure("SUSPICIOUS", foreground=YELLOW)

        btn_row = tk.Frame(frame, bg=BG)
        btn_row.pack(fill="x", pady=(6,0))
        self._btn(btn_row, "🔄 Refresh",  self._refresh_logs,  ACCENT).pack(side="left", padx=2)
        self._btn(btn_row, "⬇ Export CSV", self._export,       FG).pack(side="left", padx=2)

    # ── Tools tab ─────────────────────────────────────────────────────────
    def _build_tools_tab(self):
        frame = tk.Frame(self.tab_tools, bg=BG)
        frame.pack(fill="both", expand=True, padx=20, pady=20)

        # iptables section
        ip_box = tk.LabelFrame(frame, text="  iptables Integration  ",
                               bg=BG, fg=ACCENT, font=FONT_H2,
                               bd=1, relief="flat", highlightbackground=BORDER)
        ip_box.pack(fill="x", pady=(0,16))

        tk.Label(ip_box, text="Apply all BLOCK rules to the system firewall (Linux only).",
                 bg=BG, fg=FG_DIM, font=FONT_SM).pack(anchor="w", padx=12, pady=(8,4))
        self._btn(ip_box, "⚡  Apply iptables Rules", self._apply_iptables, RED).pack(anchor="w", padx=12, pady=8)

        # Quick block
        qb_box = tk.LabelFrame(frame, text="  Quick Block IP  ",
                               bg=BG, fg=ACCENT, font=FONT_H2,
                               bd=1, relief="flat", highlightbackground=BORDER)
        qb_box.pack(fill="x", pady=(0,16))

        row = tk.Frame(qb_box, bg=BG)
        row.pack(fill="x", padx=12, pady=10)
        tk.Label(row, text="IP Address:", bg=BG, fg=FG_DIM, font=FONT_SM).pack(side="left")
        self.quick_ip = tk.StringVar()
        self._entry(row, textvariable=self.quick_ip, width=20).pack(side="left", padx=8)
        self._btn(row, "Block Now", self._quick_block, RED).pack(side="left")

        # Log viewer
        log_box = tk.LabelFrame(frame, text="  Firewall Log File  ",
                                bg=BG, fg=ACCENT, font=FONT_H2,
                                bd=1, relief="flat", highlightbackground=BORDER)
        log_box.pack(fill="both", expand=True)

        self.log_text = tk.Text(log_box, bg=BG2, fg=FG_DIM, font=("Consolas", 9),
                                relief="flat", state="disabled", wrap="none",
                                height=12)
        self.log_text.pack(fill="both", expand=True, padx=8, pady=8)
        self._btn(log_box, "🔄 Reload Log File", self._reload_log_file, ACCENT).pack(anchor="w", padx=8, pady=(0,8))
        self._reload_log_file()

    # ── Callbacks ──────────────────────────────────────────────────────────
    def _on_packet(self, entry):
        with self._live_lock:
            self._live_buffer.append(entry)
        self.root.after(0, self._flush_live_buffer)

    def _flush_live_buffer(self):
        if self.live_pause.get():
            with self._live_lock:
                self._live_buffer.clear()
            return
        with self._live_lock:
            buf = list(self._live_buffer)
            self._live_buffer.clear()

        filt = self.live_filter.get().lower()
        action_filt = self.live_action_filter.get()

        for e in buf:
            tag = e.action.replace("ED","").replace("SUSPICIOUS","SUSPICIOUS")
            tag = "BLOCKED" if "BLOCK" in e.action else ("SUSPICIOUS" if "SUSP" in e.action else "ALLOWED")
            if action_filt != "ALL" and action_filt not in e.action:
                continue
            row = (e.timestamp, e.action, e.protocol, e.src_ip, e.src_port,
                   e.dst_ip, e.dst_port, e.rule_name, e.flags, e.size)
            if filt and not any(filt in str(v).lower() for v in row):
                continue
            self.live_tree.insert("", 0, values=row, tags=(tag,))

        # Cap live tree at 500 rows
        children = self.live_tree.get_children()
        if len(children) > 500:
            for iid in children[500:]:
                self.live_tree.delete(iid)

    def _apply_live_filter(self):
        pass  # filter applied in flush

    def _clear_live(self):
        self.live_tree.delete(*self.live_tree.get_children())

    def _refresh_rules(self):
        self.rules_tree.delete(*self.rules_tree.get_children())
        for r in self.engine.get_rules():
            tag = "disabled" if not r.enabled else ("BLOCK" if r.action=="BLOCK" else "ALLOW")
            self.rules_tree.insert("", "end", iid=str(r.id), tags=(tag,),
                values=(r.id, r.name, r.action, r.direction, r.protocol,
                        r.src_ip, r.dst_port, "✓" if r.enabled else "✗", r.hits))

    def _refresh_logs(self):
        self.log_tree.delete(*self.log_tree.get_children())
        for e in self.engine.get_log():
            tag = "BLOCKED" if "BLOCK" in e.action else ("SUSPICIOUS" if "SUSP" in e.action else "ALLOWED")
            self.log_tree.insert("", "end", tags=(tag,),
                values=(e.timestamp, e.action, e.protocol, e.src_ip, e.src_port,
                        e.dst_ip, e.dst_port, e.rule_name))

    def _refresh_stats(self):
        stats = self.engine.get_stats()
        for k, lbl in self.stat_labels.items():
            lbl.config(text=str(stats.get(k, 0)))
        self.root.after(1000, self._refresh_stats)

    def _add_rule(self):
        try:
            kwargs = {k: v.get() for k, v in self.rule_vars.items()}
            if not kwargs["name"]:
                messagebox.showwarning("Missing", "Rule name is required.")
                return
            self.engine.add_rule(**kwargs)
            self._refresh_rules()
            messagebox.showinfo("Rule Added", f"Rule '{kwargs['name']}' added.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _delete_rule(self):
        sel = self.rules_tree.selection()
        if not sel:
            messagebox.showwarning("Select a rule", "Please select a rule to delete.")
            return
        rid = int(sel[0])
        self.engine.remove_rule(rid)
        self._refresh_rules()

    def _toggle_rule(self):
        sel = self.rules_tree.selection()
        if not sel:
            return
        self.engine.toggle_rule(int(sel[0]))
        self._refresh_rules()

    def _start(self):
        if not self.engine.running:
            self.engine.start()
            self._update_status("● RUNNING", GREEN)

    def _stop(self):
        self.engine.stop()
        self._update_status("■ STOPPED", RED)

    def _update_status(self, text, color):
        self.status_var.set(text)
        self.status_lbl.config(fg=color)

    def _export(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                            filetypes=[("CSV","*.csv"),("All","*.*")])
        if path:
            self.engine.export_log(path)
            messagebox.showinfo("Exported", f"Log exported to:\n{path}")

    def _apply_iptables(self):
        ok, msg = self.engine.apply_iptables()
        if ok:
            messagebox.showinfo("iptables", msg)
        else:
            messagebox.showwarning("iptables", msg)

    def _quick_block(self):
        ip = self.quick_ip.get().strip()
        if not ip:
            messagebox.showwarning("Input", "Enter an IP address.")
            return
        self.engine.add_rule(
            name=f"Quick Block {ip}",
            action="BLOCK",
            direction="BOTH",
            protocol="ANY",
            src_ip=ip,
            description="Quick block via GUI",
        )
        self._refresh_rules()
        messagebox.showinfo("Blocked", f"IP {ip} blocked.")
        self.quick_ip.set("")

    def _reload_log_file(self):
        try:
            with open("firewall.log") as f:
                content = f.read()[-8000:]
        except FileNotFoundError:
            content = "(log file not found — engine not yet started)"
        self.log_text.config(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.insert("end", content)
        self.log_text.see("end")
        self.log_text.config(state="disabled")


# ── Entry point ────────────────────────────────────────────────────────────
def main():
    root = tk.Tk()
    app = FirewallGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
