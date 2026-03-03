#!/usr/bin/env python3
"""
PyFirewall Launcher
Tries GUI first, falls back to CLI monitor.
"""
import sys

def launch_gui():
    try:
        import tkinter as tk
        root = tk.Tk()
        from firewall_gui import FirewallGUI
        app = FirewallGUI(root)
        root.mainloop()
    except Exception as e:
        print(f"[!] GUI failed: {e}")
        return False
    return True

def launch_cli():
    from firewall_cli import main
    sys.argv = ["pyfirewall", "monitor"]
    main()

if __name__ == "__main__":
    if "--cli" in sys.argv:
        launch_cli()
    elif not launch_gui():
        launch_cli()
