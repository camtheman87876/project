"""Improved Cyber Toolkit GUI with better styling and offensive tools support."""

import importlib.util
import os
import sys
import threading
import traceback

ROOT = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(ROOT, "plugins")
sys.path.insert(0, ROOT)

FIELD_TYPES = {"text", "password", "file", "dir", "int", "choice"}


def validate(mod):
    for attr in ("NAME", "DESCRIPTION", "FIELDS", "run"):
        if not hasattr(mod, attr):
            return f"missing {attr}"
    if not callable(mod.run):
        return "run must be a function"
    for f in mod.FIELDS:
        if "name" not in f or f.get("type", "text") not in FIELD_TYPES:
            return f"bad field: {f}"
    return None


def load_plugins():
    tools, errors = [], []
    if not os.path.isdir(PLUGIN_DIR):
        return tools, errors
    for fn in sorted(os.listdir(PLUGIN_DIR)):
        if not fn.endswith(".py") or fn.startswith("_"):
            continue
        try:
            spec = importlib.util.spec_from_file_location("plugin_" + fn[:-3], os.path.join(PLUGIN_DIR, fn))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            err = validate(mod)
            (errors.append((fn, err)) if err else tools.append(mod))
        except Exception as e:
            errors.append((fn, f"{type(e).__name__}: {e}"))
    return tools, errors


def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    tools, errors = load_plugins()

    root = tk.Tk()
    root.title("Cyber Toolkit — Final Project")
    root.geometry("1100x700")
    root.minsize(900, 560)
    root.configure(bg="#1e1e2e")

    # Dark theme styling
    style = ttk.Style()
    style.theme_use("clam")

    bg = "#1e1e2e"
    sidebar_bg = "#181825"
    accent = "#89b4fa"
    defense = "#a6e3a1"
    offense = "#f38ba8"
    text_fg = "#cdd6f4"
    entry_bg = "#313244"
    button_bg = "#45475a"

    style.configure("TFrame", background=bg)
    style.configure("Sidebar.TFrame", background=sidebar_bg)
    style.configure("TLabel", background=bg, foreground=text_fg, font=("Segoe UI", 10))
    style.configure("Title.TLabel", background=bg, foreground=accent, font=("Segoe UI", 16, "bold"))
    style.configure("Desc.TLabel", background=bg, foreground="#a6adc8", font=("Segoe UI", 9))
    style.configure("TButton", background=button_bg, foreground=text_fg, font=("Segoe UI", 10, "bold"), borderwidth=0)
    style.map("TButton", background=[("active", accent), ("pressed", "#74c7ec")])
    style.configure("Treeview", background=sidebar_bg, foreground=text_fg, fieldbackground=sidebar_bg, font=("Segoe UI", 10), rowheight=24)
    style.configure("Treeview.Heading", background="#11111b", foreground=accent, font=("Segoe UI", 10, "bold"))
    style.map("Treeview", background=[("selected", "#45475a")], foreground=[("selected", accent)])

    # Layout
    side = ttk.Frame(root, style="Sidebar.TFrame", padding=8)
    side.pack(side="left", fill="y")
    main = ttk.Frame(root, padding=14)
    main.pack(side="right", fill="both", expand=True)

    # Sidebar header
    ttk.Label(side, text="TOOLS", font=("Segoe UI", 11, "bold"), foreground=accent, background=sidebar_bg).pack(anchor="w", pady=(0, 6))

    tree = ttk.Treeview(side, show="tree", height=28, selectmode="browse")
    tree.pack(fill="y", expand=True, padx=2)

    cats, index = {}, {}
    for m in tools:
        cat = getattr(m, "CATEGORY", "Tools")
        if cat not in cats:
            cats[cat] = tree.insert("", "end", text=cat, open=True)
        index[tree.insert(cats[cat], "end", text=m.NAME)] = m
    if errors:
        bad = tree.insert("", "end", text=f"Plugin errors ({len(errors)})", open=False)
        for fn, e in errors:
            tree.insert(bad, "end", text=fn)

    # Main area
    title = ttk.Label(main, text="Select a tool", style="Title.TLabel")
    title.pack(anchor="w")
    desc = ttk.Label(main, wraplength=720, justify="left", style="Desc.TLabel")
    desc.pack(anchor="w", pady=(2, 10))

    form = ttk.Frame(main)
    form.pack(fill="x", pady=(0, 8))

    run_btn = ttk.Button(main, text="▶  Run Tool")
    run_btn.pack(anchor="w", pady=6)

    out = tk.Text(main, wrap="word", height=20, bg="#11111b", fg=text_fg, insertbackground=accent,
                  font=("Consolas", 10), relief="flat", padx=8, pady=8)
    out.pack(fill="both", expand=True)

    state = {"mod": None, "vars": {}}

    def show(text):
        out.configure(state="normal")
        out.delete("1.0", "end")
        out.insert("end", text)
        out.configure(state="disabled")

    def select(_e=None):
        sel = tree.selection()
        if not sel:
            return
        mod = index.get(sel[0])
        if mod is None:
            if tree.parent(sel[0]) and tree.item(tree.parent(sel[0]), "text").startswith("Plugin errors"):
                fn = tree.item(sel[0], "text")
                show("\n".join(e for f, e in errors if f == fn))
            return
        state["mod"], state["vars"] = mod, {}
        for w in form.winfo_children():
            w.destroy()
        title.config(text=mod.NAME)
        desc.config(text=mod.DESCRIPTION)
        show("")
        for i, f in enumerate(mod.FIELDS):
            ttk.Label(form, text=f.get("label", f["name"])).grid(row=i, column=0, sticky="w", pady=3)
            var = tk.StringVar(value=str(f.get("default", "")))
            kind = f.get("type", "text")
            if kind == "choice":
                w = ttk.Combobox(form, textvariable=var, values=f.get("choices", []), state="readonly", width=48)
                if f.get("choices") and not var.get():
                    var.set(f["choices"][0])
            else:
                w = ttk.Entry(form, textvariable=var, width=50, show="*" if kind == "password" else "",
                              font=("Segoe UI", 10))
            w.grid(row=i, column=1, padx=8, pady=3)
            if kind in ("file", "dir"):
                pick = filedialog.askopenfilename if kind == "file" else filedialog.askdirectory
                ttk.Button(form, text="Browse", command=lambda v=var, p=pick: v.set(p() or v.get())).grid(row=i, column=2, padx=4)
            state["vars"][f["name"]] = (var, kind)

    def go():
        mod = state["mod"]
        if mod is None:
            return
        kwargs = {}
        for name, (var, kind) in state["vars"].items():
            val = var.get()
            if kind == "int":
                try:
                    val = int(val)
                except ValueError:
                    messagebox.showerror("Input error", f"{name} must be a number")
                    return
            kwargs[name] = val
        run_btn.config(state="disabled")
        show("Running...")

        def work():
            try:
                result = str(mod.run(**kwargs))
            except Exception as e:
                result = f"Error: {e}\n\n{traceback.format_exc()}"
            root.after(0, lambda: (show(result), run_btn.config(state="normal")))

        threading.Thread(target=work, daemon=True).start()

    run_btn.config(command=go)
    tree.bind("<<TreeviewSelect>>", select)

    # Status bar
    status = ttk.Label(root, text="Ready — Authorized use only", background="#11111b", foreground="#6c7086",
                       font=("Segoe UI", 8), anchor="w", padding=4)
    status.pack(side="bottom", fill="x")

    root.mainloop()


if __name__ == "__main__":
    if "--check" in sys.argv:
        tools, errors = load_plugins()
        for m in tools:
            print(f"OK   {m.NAME}")
        for fn, e in errors:
            print(f"FAIL {fn}: {e}")
        print(f"\n{len(tools)} loaded, {len(errors)} failed")
        sys.exit(1 if errors else 0)
    run_gui()
