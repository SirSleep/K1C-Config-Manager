#!/usr/bin/env python3
# K1C Config Manager
# Features:
# - SSH to K1/K1C (root) and manage .cfg files in /usr/data/printer_data/config (non-recursive)
# - List .cfg filenames, download selected, upload selected (only .cfg), backup all .cfg to ZIP
# - In-app viewer/editor for quick tweaks (open, edit, save to remote, save as local)
# - Network scan with status text, progress bar, and cancel; auto-select single hit and auto-refresh file list
# - Creality Helper Script utilities: install from GitHub, offline upload (.sh/.zip), open helper menu
#
# Build: pyinstaller --noconfirm --onefile K1C-Config-Manager.py

import tkinter as tk
from tkinter import filedialog, messagebox
from tkinter import ttk
import threading
import paramiko
import sys
import os
import socket
import subprocess
import re
import ipaddress
import shutil
import zipfile
from queue import Queue

# ---------------- Constants ----------------

CONFIG_DIR = "/usr/data/printer_data/config"
SSH_PORT = 22
CONNECT_TIMEOUT = 0.4
SSH_TIMEOUT = 10

# Helper script controls
GITHUB_DIR = "/usr/data/helper-script"
GITHUB_SCRIPT = f"{GITHUB_DIR}/helper.sh"
GITHUB_REPO = "https://github.com/Guilouz/Creality-Helper-Script.git"

# ---------------- SSH helpers ----------------

def ssh_connect(ip, password, timeout=SSH_TIMEOUT):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(ip, username="root", password=password,
                   look_for_keys=False, allow_agent=False, timeout=timeout)
    return client

def ssh_exec_simple(ip, password, cmd, timeout=60):
    client = ssh_connect(ip, password, timeout=SSH_TIMEOUT)
    try:
        stdin, stdout, stderr = client.exec_command(cmd, get_pty=False, timeout=timeout)
        out = stdout.read().decode("utf-8", "ignore")
        err = stderr.read().decode("utf-8", "ignore")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
    finally:
        client.close()

def ssh_read_file(ip, password, remote_path):
    client = ssh_connect(ip, password, timeout=SSH_TIMEOUT)
    try:
        stdin, stdout, stderr = client.exec_command(f'cat "{remote_path}"', get_pty=False, timeout=60)
        data = stdout.read()
        err = stderr.read()
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            raise RuntimeError(err.decode("utf-8", errors="ignore") or f"Remote returned {rc}")
        return data
    finally:
        client.close()

def ssh_write_file(ip, password, remote_path, data: bytes):
    client = ssh_connect(ip, password, timeout=SSH_TIMEOUT)
    try:
        transport = client.get_transport()
        chan = transport.open_session()
        chan.exec_command(f'cat > "{remote_path}"')
        chan.sendall(data)
        chan.shutdown_write()
        rc = chan.recv_exit_status()
        chan.close()
        if rc != 0:
            raise RuntimeError("Remote write failed with exit code %d" % rc)
    finally:
        client.close()

def ssh_stream_command(ip, password, cmd, on_data=None, timeout=180):
    client = ssh_connect(ip, password, timeout=SSH_TIMEOUT)
    try:
        transport = client.get_transport()
        chan = transport.open_session()
        chan.get_pty()  # enable live progress output
        chan.exec_command(cmd)
        buf = []
        while True:
            done = chan.exit_status_ready()
            if chan.recv_ready():
                chunk = chan.recv(4096).decode("utf-8", "ignore")
                buf.append(chunk)
                if on_data:
                    on_data(chunk)
            if chan.recv_stderr_ready():
                chunk = chan.recv_stderr(4096).decode("utf-8", "ignore")
                buf.append(chunk)
                if on_data:
                    on_data(chunk)
            if done and not chan.recv_ready() and not chan.recv_stderr_ready():
                rc = chan.recv_exit_status()
                return rc, "".join(buf)
    finally:
        client.close()

# ---------------- Network discovery ----------------

_speed_re = re.compile(r"(\d+(?:\.\d+)?)\s*(KiB|MiB|KB|MB)/s", re.IGNORECASE)
def parse_speed_from_text(text):
    tail = text[-4096:]
    m = None
    for m in _speed_re.finditer(tail):
        pass
    if not m:
        return ""
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit in ("kib", "kb"):
        if val >= 1024:
            return f"{val/1024:.1f} MB/s"
        return f"{val:.1f} KB/s"
    return f"{val:.1f} MB/s"

def _parse_ipconfig_windows():
    try:
        out = subprocess.check_output(["ipconfig"], encoding="utf-8", errors="ignore")
    except Exception:
        return []
    blocks = re.split(r"\r?\n\r?\n", out)
    nets = []
    for b in blocks:
        ipv4 = re.search(r"IPv4 Address[ .]*:\s*([\d\.]+)", b)
        mask = re.search(r"Subnet Mask[ .]*:\s*([\d\.]+)", b)
        if ipv4 and mask:
            ip = ipv4.group(1)
            netmask = mask.group(1)
            try:
                prefix = ipaddress.IPv4Network(f"0.0.0.0/{netmask}", strict=False).prefixlen
                if prefix < 24:
                    prefix = 24
                network = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
                nets.append(network)
            except Exception:
                continue
    return nets

def _parse_ipconfig_posix():
    nets = []
    try:
        out = subprocess.check_output(["ip", "-4", "addr"], encoding="utf-8", errors="ignore")
        for line in out.splitlines():
            m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
            if m:
                ip = m.group(1)
                prefix = int(m.group(2))
                if prefix < 24:
                    prefix = 24
                nets.append(ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False))
        return nets
    except Exception:
        pass
    try:
        out = subprocess.check_output(["ifconfig"], encoding="utf-8", errors="ignore")
        for m in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+0x([0-9a-fA-F]+)", out):
            ip = m.group(1)
            hexmask = m.group(2)
            mask = ".".join(str(int(hexmask[i:i+2], 16)) for i in range(0, 8, 2))
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}", strict=False).prefixlen
            if prefix < 24:
                prefix = 24
            nets.append(ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False))
    except Exception:
        pass
    return nets

def discover_local_subnets():
    nets = _parse_ipconfig_windows() if os.name == "nt" else _parse_ipconfig_posix()
    uniq = []
    seen = set()
    for n in nets:
        if n.with_prefixlen not in seen:
            uniq.append(n)
            seen.add(n.with_prefixlen)
    return uniq

def probe_ssh(ip):
    try:
        with socket.create_connection((str(ip), SSH_PORT), CONNECT_TIMEOUT) as s:
            s.settimeout(CONNECT_TIMEOUT)
            try:
                s.recv(128)
            except Exception:
                pass
        return True
    except Exception:
        return False

def scan_networks(nets, progress_cb=None, stop_event=None):
    candidates = []
    q = Queue()
    for n in nets:
        for host in n.hosts():
            q.put(str(host))
    total = q.qsize()
    done = 0
    lock = threading.Lock()

    def worker_probe():
        nonlocal done
        while True:
            if stop_event and stop_event.is_set():
                break
            try:
                ip = q.get_nowait()
            except Exception:
                break
            ok = probe_ssh(ip)
            with lock:
                done += 1
                if progress_cb:
                    try:
                        progress_cb(done, total)
                    except Exception:
                        pass
                if ok:
                    candidates.append(ip)
            q.task_done()

    threads = []
    workers = min(128, (os.cpu_count() or 2) * 16)
    for _ in range(workers):
        t = threading.Thread(target=worker_probe, daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    return candidates

def verify_k1c(ip, password):
    try:
        client = ssh_connect(ip, password)
        try:
            stdin, stdout, stderr = client.exec_command(f'test -d "{CONFIG_DIR}" && echo OK || echo NO', get_pty=False)
            ok = stdout.read().decode("utf-8", "ignore").strip() == "OK"
            stdin, stdout, stderr = client.exec_command("cat /etc/hostname 2>/dev/null || hostname", get_pty=False)
            hostname = stdout.read().decode("utf-8", "ignore").strip()
            return ok, hostname or "?"
        finally:
            client.close()
    except Exception as e:
        return False, str(e)

# ---------------- App ----------------

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("K1C Config Manager")
        self.geometry("1000x640")
        self.resizable(True, True)

        self.ip_var = tk.StringVar()
        self.pw_var = tk.StringVar()
        self.status = tk.StringVar(value="Idle")
        self.selected_file = tk.StringVar(value="(none)")
        self._scan_stop = threading.Event()
        self._last_helper_path = ""

        # --- Top connection row ---
        row = 0
        tk.Label(self, text="Printer IP:").grid(row=row, column=0, sticky="e", padx=8, pady=8)
        tk.Entry(self, textvariable=self.ip_var, width=28).grid(row=row, column=1, sticky="w", padx=8)
        tk.Button(self, text="Find Printer", command=self.find_printer).grid(row=row, column=2, padx=6)
        row += 1

        tk.Label(self, text="Root Password:").grid(row=row, column=0, sticky="e", padx=8, pady=8)
        tk.Entry(self, textvariable=self.pw_var, width=28).grid(row=row, column=1, sticky="w", padx=8)
        tk.Button(self, text="Refresh List", command=self.refresh_list).grid(row=row, column=2, padx=6)
        row += 1

        # --- Center: split left (list) / right (editor) ---
        center = tk.Frame(self)
        center.grid(row=row, column=0, columnspan=3, sticky="nsew", padx=8, pady=6)
        self.grid_rowconfigure(row, weight=1)
        self.grid_columnconfigure(0, weight=1)

        left = tk.Frame(center, bd=1, relief="groove")
        left.pack(side="left", fill="both", expand=True, padx=(0,6))
        right = tk.LabelFrame(center, text="Quick Editor")
        right.pack(side="left", fill="both", expand=True)

        # Left: listbox with scrollbar
        left.grid_rowconfigure(0, weight=1)
        left.grid_columnconfigure(0, weight=1)
        self.file_list = tk.Listbox(left, height=18, activestyle="dotbox", exportselection=False)
        self.file_list.grid(row=0, column=0, sticky="nsew")
        yscroll = tk.Scrollbar(left, orient="vertical", command=self.file_list.yview)
        yscroll.grid(row=0, column=1, sticky="ns")
        self.file_list.config(yscrollcommand=yscroll.set)
        self.file_list.bind("<<ListboxSelect>>", self.on_select)
        self.file_list.bind("<Double-Button-1>", self.open_in_editor)

        # Selected label + actions
        lf = tk.Frame(left)
        lf.grid(row=1, column=0, columnspan=2, sticky="we", pady=(6,2))
        tk.Label(lf, text="Selected:").pack(side="left")
        tk.Label(lf, textvariable=self.selected_file, anchor="w").pack(side="left", padx=6)

        btns = tk.Frame(left)
        btns.grid(row=2, column=0, columnspan=2, pady=6)
        self.btn_download = tk.Button(btns, text="Download Selected", command=self.download_selected, width=20)
        self.btn_upload = tk.Button(btns, text="Upload Selected", command=self.upload_selected, width=20)
        self.btn_backup = tk.Button(btns, text="Backup All .cfg (ZIP)", command=self.backup_all_cfg, width=22)
        self.btn_download.grid(row=0, column=0, padx=6, pady=4)
        self.btn_upload.grid(row=0, column=1, padx=6, pady=4)
        self.btn_backup.grid(row=0, column=2, padx=6, pady=4)

        # Right: editor area
        right.grid_rowconfigure(0, weight=1)
        right.grid_columnconfigure(0, weight=1)
        self.editor = tk.Text(right, wrap="none", undo=True)
        self.editor.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)
        # scrollbars
        ey = tk.Scrollbar(right, orient="vertical", command=self.editor.yview)
        ex = tk.Scrollbar(right, orient="horizontal", command=self.editor.xview)
        self.editor.config(yscrollcommand=ey.set, xscrollcommand=ex.set)
        ey.grid(row=0, column=1, sticky="ns")
        ex.grid(row=1, column=0, sticky="we", padx=6)
        # editor buttons
        ebtns = tk.Frame(right)
        ebtns.grid(row=2, column=0, columnspan=2, sticky="we", padx=6, pady=(0,6))
        self.btn_open_editor = tk.Button(ebtns, text="Open Selected in Editor", command=self.open_in_editor, width=24)
        self.btn_save_remote = tk.Button(ebtns, text="Save Editor to Remote", command=self.save_editor_to_remote, width=24)
        self.btn_save_local = tk.Button(ebtns, text="Save Editor As (.cfg)", command=self.save_editor_local, width=24)
        self.btn_open_editor.pack(side="left", padx=4)
        self.btn_save_remote.pack(side="left", padx=4)
        self.btn_save_local.pack(side="left", padx=4)

        row += 1

        # --- Helper script buttons (kept) ---
        helper = tk.LabelFrame(self, text="Creality Helper Script")
        helper.grid(row=row, column=0, columnspan=3, sticky="we", padx=8, pady=6)
        self.btn_install_git = tk.Button(helper, text="Install from GitHub", command=self.install_helper_from_github, width=20)
        self.btn_offline_upload = tk.Button(helper, text="Offline upload (.sh / .zip)", command=self.upload_helper, width=24)
        self.btn_open_menu = tk.Button(helper, text="Open helper menu", command=self.open_helper_menu, width=20)
        self.btn_install_git.grid(row=0, column=0, padx=6, pady=4)
        self.btn_offline_upload.grid(row=0, column=1, padx=6, pady=4)
        self.btn_open_menu.grid(row=0, column=2, padx=6, pady=4)

        # --- Disclaimers (no emojis) ---
        row += 1
        disc1 = tk.Label(self, text="WARNING: DO NOT REMOVE POWER DURING ANY ACTION WITH THIS PROGRAM!", font=("TkDefaultFont", 10, "bold"), bg="yellow")
        disc1.grid(row=row, column=0, columnspan=3, sticky="we", padx=8, pady=2)
        row += 1
        disc2 = tk.Label(self, text="After uploading or changing settings, it is recommended to power cycle the printer.", font=("TkDefaultFont", 10, "bold"), bg="yellow")
        disc2.grid(row=row, column=0, columnspan=3, sticky="we", padx=8, pady=2)
        row += 1

        # --- Status + scan progress ---
        tk.Label(self, textvariable=self.status, anchor="w").grid(row=row, column=0, columnspan=3, sticky="we", padx=8, pady=2)
        row += 1
        prog_frame = tk.Frame(self)
        prog_frame.grid(row=row, column=0, columnspan=3, sticky="we", padx=8, pady=4)
        self.scan_prog = ttk.Progressbar(prog_frame, mode="determinate")
        self.scan_prog.pack(side="left", fill="x", expand=True)
        self.btn_cancel_scan = tk.Button(prog_frame, text="Cancel scan", command=self._cancel_scan, state="disabled")
        self.btn_cancel_scan.pack(side="left", padx=6)
        self._set_scan_widgets_visible(False)

    # --------------- UI Helpers ---------------
    def _set_scan_widgets_visible(self, visible: bool):
        try:
            if visible:
                self.scan_prog.stop()
                self.scan_prog.configure(mode="determinate", value=0, maximum=100)
                self.btn_cancel_scan.config(state="normal")
            else:
                self.scan_prog.stop()
                self.scan_prog.configure(mode="determinate", value=0, maximum=100)
                self.btn_cancel_scan.config(state="disabled")
        except Exception:
            pass

    def _cancel_scan(self):
        try:
            self._scan_stop.set()
            self.status.set("Scan cancelled")
        except Exception:
            pass

    def _validate(self):
        ip = self.ip_var.get().strip()
        pw = self.pw_var.get()
        if not ip:
            messagebox.showerror("Missing IP", "Enter the printer IP address (or click Find Printer).")
            return None
        if not pw:
            messagebox.showerror("Missing Password", "Enter the root password shown on the printer.")
            return None
        return ip, pw

    def _run_bg(self, target, *args):
        t = threading.Thread(target=target, args=args, daemon=True)
        t.start()

    # --------------- Events / selections ---------------
    def on_select(self, event=None):
        sel = self._current_selection()
        self.selected_file.set(sel if sel else "(none)")

    def _current_selection(self):
        idxs = self.file_list.curselection()
        if not idxs:
            return ""
        return self.file_list.get(idxs[0])

    # --------------- Editor actions ---------------
    def open_in_editor(self, event=None):
        sel = self._current_selection()
        if not sel:
            messagebox.showwarning("No selection", "Select a .cfg file to open in the editor.")
            return
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        self.status.set(f"Opening {sel} in editor...")
        def worker():
            try:
                data = ssh_read_file(ip, pw, f"{CONFIG_DIR}/{sel}")
                text = data.decode("utf-8", "ignore")
                def _ui():
                    self.editor.delete("1.0", "end")
                    self.editor.insert("1.0", text)
                    self.status.set(f"Loaded {sel} into editor")
                self.after(0, _ui)
            except Exception as e:
                self.status.set("Editor load failed")
                messagebox.showerror("Load failed", str(e))
        self._run_bg(worker)

    def save_editor_to_remote(self):
        sel = self._current_selection()
        if not sel:
            messagebox.showwarning("No selection", "Select a remote .cfg file to overwrite.")
            return
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        content = self.editor.get("1.0", "end-1c").encode("utf-8")
        if not messagebox.askyesno("Confirm save", f"Overwrite remote file:\n{CONFIG_DIR}/{sel}\nwith editor contents?"):
            return
        self.status.set(f"Saving editor -> {sel} ...")
        def worker():
            try:
                ssh_write_file(ip, pw, f"{CONFIG_DIR}/{sel}", content)
                self.status.set("Remote save complete")
                messagebox.showinfo("Saved", f"Updated {sel} on the printer")
            except Exception as e:
                self.status.set("Remote save failed")
                messagebox.showerror("Save failed", str(e))
        self._run_bg(worker)

    def save_editor_local(self):
        sel = self._current_selection() or "edited.cfg"
        dest = filedialog.asksaveasfilename(title="Save editor contents as...", defaultextension=".cfg", initialfile=sel)
        if not dest:
            return
        data = self.editor.get("1.0", "end-1c").encode("utf-8")
        try:
            with open(dest, "wb") as f:
                f.write(data)
            self.status.set(f"Editor contents saved to: {dest}")
            messagebox.showinfo("Saved", f"Saved to:\n{dest}")
        except Exception as e:
            messagebox.showerror("Save failed", str(e))

    # --------------- Core actions ---------------
    def find_printer(self):
        pw = self.pw_var.get()
        if not pw:
            messagebox.showwarning("Password required", "Enter the root password first so I can verify the device.")
            return

        self.status.set("Scanning local network(s) for SSH...")
        self._scan_stop.clear()
        self._set_scan_widgets_visible(True)
        self.scan_prog.configure(mode="determinate", value=0)
        self.btn_cancel_scan.config(state="normal")

        nets = discover_local_subnets()
        if not nets:
            messagebox.showwarning("No networks", "Could not detect local networks. Enter IP manually.")
            self.status.set("Idle")
            self._set_scan_widgets_visible(False)
            return

        safe_nets = []
        for n in nets:
            if n.num_addresses > 512:
                ip = n.network_address + 1
                base24 = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                safe_nets.append(base24)
            else:
                safe_nets.append(n)

        def progress(done, total):
            def _ui():
                self.status.set(f"Scanning (SSH probe)... {done}/{total}")
                try:
                    self.scan_prog.configure(maximum=total)
                    self.scan_prog.configure(value=done)
                except Exception:
                    pass
            self.after(0, _ui)

        def run_scan_and_verify():
            candidates = scan_networks(safe_nets, progress_cb=progress, stop_event=self._scan_stop)
            verified = []
            self.status.set("Verifying candidates...")
            self.after(0, lambda: (self.scan_prog.configure(mode="indeterminate"), self.scan_prog.start(80)))
            for ip in candidates:
                if self._scan_stop.is_set():
                    break
                ok, host = verify_k1c(ip, pw)
                if ok:
                    verified.append((ip, host))
            self.after(0, self._scan_done_verified, verified)

        self._run_bg(run_scan_and_verify)

    def _scan_done_verified(self, verified):
        self.scan_prog.stop()
        self._set_scan_widgets_visible(False)
        if not verified:
            self.status.set("No K1/K1C verified / wrong password. Enter IP manually, or try again")
            return
        if len(verified) == 1:
            ip, host = verified[0]
            self.ip_var.set(ip)
            self.status.set(f"K1/K1C found at {ip} (host {host})")
            self.refresh_list()
            return

        chooser = tk.Toplevel(self)
        chooser.title("Select K1/K1C")
        chooser.geometry("520x280")
        tk.Label(chooser, text="Select your K1/K1C:").pack(pady=6)
        lb = tk.Listbox(chooser, height=8)
        for ip, host in verified:
            lb.insert(tk.END, f"{ip}    host={host}")
        lb.pack(fill="both", expand=True, padx=8, pady=6)
        def choose():
            sel = lb.curselection()
            if sel:
                line = lb.get(sel[0])
                ip = line.split()[0]
                self.ip_var.set(ip)
                self.status.set(f"Selected {ip}")
                chooser.destroy()
                self.refresh_list()
            else:
                messagebox.showwarning("Pick one", "Select a device from the list.")
        tk.Button(chooser, text="Use Selected", command=choose).pack(pady=6)

    def refresh_list(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        self.status.set("Listing .cfg files...")

        def worker():
            try:
                cmd = f'for f in "{CONFIG_DIR}"/*.cfg; do [ -e "$f" ] && basename "$f"; done'
                rc, out, err = ssh_exec_simple(ip, pw, cmd)
                if rc != 0 and not out.strip():
                    raise RuntimeError(err or "Listing failed")
                names = [line.strip() for line in out.splitlines() if line.strip()]
                names.sort(key=lambda s: s.lower())
                self.after(0, self._populate_list, names)
                self.status.set(f"Found {len(names)} .cfg file(s).")
            except Exception as e:
                self.after(0, self._populate_list, [])
                self.status.set("List failed")
                messagebox.showerror("List failed", str(e))

        self._run_bg(worker)

    def _populate_list(self, names):
        self.file_list.delete(0, tk.END)
        for n in names:
            self.file_list.insert(tk.END, n)
        self.selected_file.set("(none)")
        self.editor.delete("1.0", "end")

    def download_selected(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        sel = self._current_selection()
        if not sel:
            messagebox.showwarning("No selection", "Select a .cfg file in the list.")
            return
        dest = filedialog.asksaveasfilename(title=f"Save {sel} as...", defaultextension=".cfg", initialfile=sel)
        if not dest:
            return
        self.status.set(f"Downloading {sel}...")
        def worker():
            try:
                data = ssh_read_file(ip, pw, f"{CONFIG_DIR}/{sel}")
                with open(dest, "wb") as f:
                    f.write(data)
                self.status.set(f"Downloaded to: {dest}")
                messagebox.showinfo("Success", f"Saved to:\n{dest}")
            except Exception as e:
                self.status.set("Download failed")
                messagebox.showerror("Download failed", str(e))
        self._run_bg(worker)

    def upload_selected(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        sel = self._current_selection()
        if not sel:
            messagebox.showwarning("No selection", "Select a remote .cfg file to overwrite.")
            return
        path = filedialog.askopenfilename(title=f"Select local .cfg to upload to {sel}", filetypes=[("Config", "*.cfg")])
        if not path:
            return
        if not path.lower().endswith(".cfg"):
            messagebox.showerror("Invalid file", "Only .cfg files are allowed.")
            return
        if not messagebox.askyesno("Confirm upload", f"Overwrite remote file:\n{CONFIG_DIR}/{sel}\nwith local:\n{path}\n?"):
            return
        with open(path, "rb") as f:
            data = f.read()
        self.status.set(f"Uploading to {sel}...")
        def worker():
            try:
                ssh_write_file(ip, pw, f"{CONFIG_DIR}/{sel}", data)
                self.status.set("Upload complete")
                self.refresh_list()
                messagebox.showinfo("Success", f"Uploaded {os.path.basename(path)} to {sel}")
            except Exception as e:
                self.status.set("Upload failed")
                messagebox.showerror("Upload failed", str(e))
        self._run_bg(worker)

    def backup_all_cfg(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        dest = filedialog.asksaveasfilename(title="Save backup ZIP as...", defaultextension=".zip", initialfile="k1c_cfg_backup.zip")
        if not dest:
            return
        self.status.set("Preparing file list...")

        def worker():
            try:
                cmd = f'for f in "{CONFIG_DIR}"/*.cfg; do [ -e "$f" ] && basename "$f"; done'
                rc, out, err = ssh_exec_simple(ip, pw, cmd)
                if rc != 0 and not out.strip():
                    raise RuntimeError(err or "Listing failed")
                names = [line.strip() for line in out.splitlines() if line.strip()]
                if not names:
                    raise RuntimeError("No .cfg files found to back up.")
                with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for name in names:
                        self.status.set(f"Downloading {name}...")
                        data = ssh_read_file(ip, pw, f"{CONFIG_DIR}/{name}")
                        zf.writestr(name, data)
                self.status.set(f"Backup written: {dest}")
                messagebox.showinfo("Backup complete", f"Saved ZIP:\n{dest}")
            except Exception as e:
                self.status.set("Backup failed")
                messagebox.showerror("Backup failed", str(e))

        self._run_bg(worker)

    # ---------- Helper script features ----------
    def install_helper_from_github(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp

        prog = tk.Toplevel(self)
        prog.title("Installing Helper from GitHub")
        prog.geometry("780x440")
        prog.resizable(True, True)

        top = tk.Frame(prog); top.pack(fill="x", padx=8, pady=6)
        step_var = tk.StringVar(value="Starting...")
        speed_var = tk.StringVar(value="Speed: —")
        tk.Label(top, textvariable=step_var).pack(side="left")
        tk.Label(top, textvariable=speed_var).pack(side="right")

        txt = tk.Text(prog, height=18)
        txt.pack(fill="both", expand=True, padx=8, pady=6)

        btns = tk.Frame(prog); btns.pack(fill="x", padx=8, pady=6)
        close_btn = tk.Button(btns, text="Close", state="disabled", command=prog.destroy)
        close_btn.pack(side="right")

        def append_text(s):
            txt.insert("end", s)
            txt.see("end")
            sp = parse_speed_from_text(txt.get("1.0", "end-1c"))
            if sp:
                speed_var.set(f"Speed: {sp}")

        def worker():
            try:
                step_var.set("Removing any previous install...")
                ssh_exec_simple(ip, pw, f'rm -rf "{GITHUB_DIR}"')
                step_var.set("Cloning repository...")
                rc, _ = ssh_stream_command(ip, pw, f'git clone --progress --depth 1 {GITHUB_REPO} "{GITHUB_DIR}"', on_data=append_text)
                if rc != 0:
                    txt.insert("end", "\nClone failed, retrying with SSL verify disabled...\n")
                    ssh_exec_simple(ip, pw, 'git config --global http.sslVerify false')
                    step_var.set("Cloning repository (retry)...")
                    rc, _ = ssh_stream_command(ip, pw, f'git clone --progress --depth 1 {GITHUB_REPO} "{GITHUB_DIR}"', on_data=append_text)
                    if rc != 0:
                        raise RuntimeError("git clone failed")

                step_var.set("Setting permissions...")
                ssh_exec_simple(ip, pw, f'chmod +x "{GITHUB_SCRIPT}"')
                self._last_helper_path = GITHUB_SCRIPT

                step_var.set("Done.")
                speed_var.set("Speed: —")
                close_btn.config(state="normal")
                messagebox.showinfo("Installed", f"Helper installed to:\n{GITHUB_DIR}\n\nUse 'Open helper menu' to run it.")
            except Exception as e:
                step_var.set("Failed.")
                close_btn.config(state="normal")
                messagebox.showerror("Install failed", str(e))

        threading.Thread(target=worker, daemon=True).start()

    def upload_helper(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        path = filedialog.askopenfilename(title="Select helper (.sh or .zip)", filetypes=[("Helper", "*.sh;*.zip"), ("All files", "*.*")])
        if not path:
            return
        ext = os.path.splitext(path)[1].lower()
        with open(path, "rb") as f:
            data = f.read()
        if ext == ".sh":
            self.status.set("Uploading helper .sh...")
            def _do_sh():
                try:
                    rc, out, err = ssh_exec_simple(ip, pw, f'mkdir -p "{GITHUB_DIR}"')
                    if rc != 0:
                        raise RuntimeError(err or out or "mkdir failed")
                    ssh_write_file(ip, pw, GITHUB_SCRIPT, data)
                    rc, out, err = ssh_exec_simple(ip, pw, f'chmod +x "{GITHUB_SCRIPT}"')
                    if rc != 0:
                        raise RuntimeError(err or out or "chmod failed")
                    self._last_helper_path = GITHUB_SCRIPT
                    self.status.set(f"Uploaded to {GITHUB_SCRIPT}")
                    messagebox.showinfo("Helper Script", f"Uploaded to:\n{GITHUB_SCRIPT}")
                except Exception as e:
                    self.status.set("Upload failed")
                    messagebox.showerror("Upload failed", str(e))
            self._run_bg(_do_sh)
        elif ext == ".zip":
            self.status.set("Uploading helper .zip...")
            def _do_zip():
                try:
                    rc, out, err = ssh_exec_simple(ip, pw, f'mkdir -p "{GITHUB_DIR}"')
                    if rc != 0:
                        raise RuntimeError(err or out or "mkdir failed")
                    zip_remote = f"{GITHUB_DIR}/helper.zip"
                    ssh_write_file(ip, pw, zip_remote, data)
                    rc, out, err = ssh_exec_simple(ip, pw, f'cd "{GITHUB_DIR}" && (unzip -o helper.zip || busybox unzip -o helper.zip)')
                    if rc != 0:
                        raise RuntimeError("Remote unzip failed. Ensure 'unzip' or 'busybox unzip' exists on the printer.")
                    ssh_exec_simple(ip, pw, f'rm -f "{zip_remote}"')
                    rc, out, err = ssh_exec_simple(ip, pw, f'if [ -f "{GITHUB_SCRIPT}" ]; then chmod +x "{GITHUB_SCRIPT}"; echo OK; else echo NO; fi')
                    if "OK" not in out:
                        raise RuntimeError("helper.sh not found after unzip.")
                    self._last_helper_path = GITHUB_SCRIPT
                    self.status.set(f"Helper extracted. Script at:\n{GITHUB_SCRIPT}")
                    messagebox.showinfo("Helper Script", f"Extracted. Helper at:\n{GITHUB_SCRIPT}")
                except Exception as e:
                    self.status.set("Upload failed")
                    messagebox.showerror("Upload failed", str(e))
            self._run_bg(_do_zip)
        else:
            messagebox.showerror("Unsupported", "Pick a .sh or .zip")

    def open_helper_menu(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        self.status.set("Opening helper menu in a new terminal...")
        def _open():
            cmd = f'ssh -t -t root@{ip} "{GITHUB_SCRIPT}"'
            if os.name == "nt":
                subprocess.Popen(['cmd.exe', '/c', 'start', '', 'cmd.exe', '/k', cmd], shell=False)
            elif sys.platform == "darwin":
                osa = f'''tell application "Terminal"
    activate
    do script "{cmd.replace('"', '\"')}"
end tell'''
                subprocess.Popen(['osascript', '-e', osa])
            else:
                candidates = ['gnome-terminal', 'konsole', 'xfce4-terminal', 'xterm', 'mate-terminal', 'lxterminal', 'alacritty', 'kitty', 'terminator']
                term = next((t for t in candidates if shutil.which(t)), None)
                if term is None:
                    messagebox.showerror("No terminal", "Could not find a terminal emulator. Run this command manually:\n\n" + cmd)
                    return
                if 'gnome-terminal' in term or 'mate-terminal' in term:
                    subprocess.Popen([term, '--', 'bash', '-lc', cmd])
                elif 'konsole' in term:
                    subprocess.Popen([term, '--noclose', '-e', 'bash', '-lc', cmd])
                elif 'xfce4-terminal' in term or 'lxterminal' in term or 'terminator' in term:
                    subprocess.Popen([term, '-e', f'bash -lc "{cmd}"'])
                else:
                    subprocess.Popen([term, '-e', cmd])
        threading.Thread(target=_open, daemon=True).start()

def main():
    try:
        import ctypes
        try:
            myappid = 'k1c.config.manager.1.1'
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
        except Exception:
            pass
    except Exception:
        pass
    app = App()
    app.mainloop()

if __name__ == "__main__":
    main()
