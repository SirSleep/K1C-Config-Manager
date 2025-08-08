
import tkinter as tk
from tkinter import filedialog, messagebox
import threading
import paramiko
import sys
import os
import socket
import subprocess
import re
import ipaddress
import shutil
from queue import Queue

PRINTER_CFG_PATH = "/usr/data/printer_data/config/printer.cfg"
GITHUB_DIR = "/usr/data/helper-script"
GITHUB_SCRIPT = f"{GITHUB_DIR}/helper.sh"
GITHUB_REPO = "https://github.com/Guilouz/Creality-Helper-Script.git"
SSH_PORT = 22
CONNECT_TIMEOUT = 0.35

# ---------------- SSH helpers ----------------

def ssh_connect(ip, password, timeout=10):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(ip, username="root", password=password, look_for_keys=False, allow_agent=False, timeout=timeout)
    return client

def ssh_exec_cat_read(ip, password, remote_path):
    client = ssh_connect(ip, password)
    try:
        stdin, stdout, stderr = client.exec_command(f'cat "{remote_path}"', get_pty=False)
        data = stdout.read()
        err = stderr.read()
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            raise RuntimeError(err.decode("utf-8", errors="ignore") or f"Remote returned {rc}")
        return data
    finally:
        client.close()

def ssh_exec_cat_write(ip, password, remote_path, data: bytes):
    client = ssh_connect(ip, password)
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

def ssh_exec_simple(ip, password, cmd):
    client = ssh_connect(ip, password, timeout=8)
    try:
        stdin, stdout, stderr = client.exec_command(cmd, get_pty=False, timeout=60)
        out = stdout.read().decode("utf-8", "ignore")
        err = stderr.read().decode("utf-8", "ignore")
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
    finally:
        client.close()

# Stream remote command (for git clone output)
def ssh_stream_command(ip, password, cmd, on_data=None, timeout=180):
    client = ssh_connect(ip, password, timeout=10)
    try:
        transport = client.get_transport()
        chan = transport.open_session()
        chan.get_pty()  # allow live progress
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

# Speed parser for git output
_speed_re = re.compile(r'(\d+(?:\.\d+)?)\s*(KiB|MiB|KB|MB)/s', re.IGNORECASE)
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

# ---------------- Network discovery ----------------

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
                banner = s.recv(128)
            except Exception:
                banner = b""
        return True, banner.decode("utf-8", errors="ignore").strip()
    except Exception:
        return False, ""

def fingerprint_k1c(ip, password):
    try:
        client = ssh_connect(ip, password, timeout=3)
        try:
            # Presence of printer.cfg path is our indicator
            stdin, stdout, stderr = client.exec_command(f'test -f "{PRINTER_CFG_PATH}" && echo OK || echo NO', get_pty=False)
            has_cfg = stdout.read().decode("utf-8", "ignore").strip() == "OK"
            # Also read hostname for info
            stdin, stdout, stderr = client.exec_command("cat /etc/hostname 2>/dev/null || hostname", get_pty=False)
            hostname = stdout.read().decode("utf-8", "ignore").strip()
            info = f"host={hostname or '?'} cfg={'yes' if has_cfg else 'no'}"
            return has_cfg, info
        finally:
            client.close()
    except Exception as e:
        return False, str(e)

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
            ok, banner = probe_ssh(ip)
            with lock:
                done += 1
                if progress_cb:
                    try:
                        progress_cb(done, total)
                    except Exception:
                        pass
                if ok:
                    candidates.append((ip, banner))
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

# ---------------- Terminal launcher ----------------

def open_helper_menu_in_terminal(ip):
    cmd = f'ssh -t -t root@{ip} "{GITHUB_SCRIPT}"'
    if os.name == "nt":
        subprocess.Popen(['cmd.exe', '/c', 'start', '', 'cmd.exe', '/k', cmd], shell=False)
    elif sys.platform == "darwin":
        osa = f'''tell application "Terminal"
    activate
    do script "{cmd.replace('"', '\\"')}"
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

# ---------------- App ----------------

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("K1C printer.cfg Tool")
        self.geometry("720x460")
        self.resizable(False, False)

        self.ip_var = tk.StringVar()
        self.pw_var = tk.StringVar()

        row = 0
        tk.Label(self, text="Printer IP:").grid(row=row, column=0, sticky="e", padx=8, pady=8)
        tk.Entry(self, textvariable=self.ip_var, width=30).grid(row=row, column=1, sticky="w", padx=8)
        tk.Button(self, text="Find Printer", command=self.find_printer).grid(row=row, column=2, padx=6)
        row += 1

        tk.Label(self, text="Root Password:").grid(row=row, column=0, sticky="e", padx=8, pady=8)
        tk.Entry(self, textvariable=self.pw_var, show="*", width=30).grid(row=row, column=1, sticky="w", padx=8)
        row += 1

        btn_frame = tk.Frame(self)
        btn_frame.grid(row=row, column=0, columnspan=3, pady=12)
        self.btn_dl = tk.Button(btn_frame, text="Download printer.cfg", command=self.download)
        self.btn_ul = tk.Button(btn_frame, text="Upload printer.cfg", command=self.upload)
        self.btn_install_git = tk.Button(btn_frame, text="Install Helper from GitHub", command=self.install_helper_from_github)
        self.btn_helper = tk.Button(btn_frame, text="Upload Helper (.sh/.zip)", command=self.upload_helper)
        self.btn_open_menu = tk.Button(btn_frame, text="Open Helper Menu", command=self.open_helper_menu)
        self.btn_dl.grid(row=0, column=0, padx=6, pady=3)
        self.btn_ul.grid(row=0, column=1, padx=6, pady=3)
        self.btn_install_git.grid(row=1, column=0, padx=6, pady=3)
        self.btn_helper.grid(row=1, column=1, padx=6, pady=3)
        self.btn_open_menu.grid(row=2, column=0, padx=6, pady=6, columnspan=2, sticky="we")
        row += 1

        # --- Disclaimers ---
        disc1 = tk.Label(self, text="⚠️ DO NOT REMOVE POWER DURING ANY ACTION WITH THIS PROGRAM!", font=("TkDefaultFont", 10, "bold"), bg="yellow")
        disc1.grid(row=row, column=0, columnspan=3, sticky="we", padx=8, pady=2)
        row += 1
        disc2 = tk.Label(self, text="⚠️ After uploading or changing settings, it is recommended to power the printer OFF and ON.", font=("TkDefaultFont", 10, "bold"), bg="yellow")
        disc2.grid(row=row, column=0, columnspan=3, sticky="we", padx=8, pady=2)
        row += 1

        self.status = tk.StringVar(value="Idle")
        tk.Label(self, textvariable=self.status, anchor="w").grid(row=row, column=0, columnspan=3, sticky="we", padx=8, pady=6)

        self._scan_stop = threading.Event()
        self._last_helper_path = ""

    # --------- UI helpers ---------

    def _validate(self):
        ip = self.ip_var.get().strip()
        pw = self.pw_var.get()
        if not ip:
            messagebox.showerror("Missing IP", "Enter the printer IP address (or click Find Printer).")
            return None
        if not pw:
            messagebox.showerror("Missing Password", "Enter the root password from the printer screen.")
            return None
        return ip, pw

    def _run_bg(self, target, *args):
        t = threading.Thread(target=target, args=args, daemon=True)
        t.start()

    # --------- Buttons ----------

    def find_printer(self):
        pw = self.pw_var.get()
        if not pw:
            messagebox.showwarning("Password needed", "Enter the root password first so I can verify the device.")
            return

        self.status.set("Scanning local network(s) for SSH...")
        for b in (self.btn_dl, self.btn_ul, self.btn_install_git, self.btn_helper, self.btn_open_menu):
            b.config(state="disabled")

        nets = discover_local_subnets()
        if not nets:
            messagebox.showwarning("No networks", "Could not detect local networks. Enter IP manually.")
            self.status.set("Idle")
            for b in (self.btn_dl, self.btn_ul, self.btn_install_git, self.btn_helper, self.btn_open_menu):
                b.config(state="normal")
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
            self.status.set(f"Scanning (SSH probe)... {done}/{total}")

        def run_scan_and_verify():
            candidates = scan_networks(safe_nets, progress_cb=progress, stop_event=self._scan_stop)
            verified = []
            self.status.set("Verifying candidates...")
            for ip, banner in candidates:
                ok, info = fingerprint_k1c(ip, pw)
                if ok:
                    verified.append((ip, info))
            self.after(0, self._scan_done_verified, verified)

        self._run_bg(run_scan_and_verify)

    def _scan_done_verified(self, verified):
        for b in (self.btn_dl, self.btn_ul, self.btn_install_git, self.btn_helper, self.btn_open_menu):
            b.config(state="normal")
        if not verified:
            self.status.set("No K1/K1C verified. Enter IP manually.")
            return
        if len(verified) == 1:
            ip, info = verified[0]
            self.ip_var.set(ip)
            self.status.set(f"K1/K1C found at {ip} ({info})")
            return
        chooser = tk.Toplevel(self)
        chooser.title("Select K1/K1C")
        chooser.geometry("480x260")
        tk.Label(chooser, text="Select your K1/K1C:").pack(pady=6)
        lb = tk.Listbox(chooser)
        for ip, info in verified:
            lb.insert(tk.END, f"{ip}    {info}")
        lb.pack(fill="both", expand=True, padx=8, pady=6)
        def choose():
            sel = lb.curselection()
            if sel:
                line = lb.get(sel[0])
                ip = line.split()[0]
                self.ip_var.set(ip)
                self.status.set(f"Selected {ip}")
                chooser.destroy()
            else:
                messagebox.showwarning("Pick one", "Select a device from the list.")
        tk.Button(chooser, text="Use Selected", command=choose).pack(pady=6)

    def download(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        dest = filedialog.asksaveasfilename(title="Save printer.cfg as...", defaultextension=".cfg", initialfile="printer.cfg")
        if not dest:
            return
        self.status.set("Downloading...")
        self._run_bg(self._download_impl, ip, pw, dest)

    def _download_impl(self, ip, pw, dest):
        try:
            data = ssh_exec_cat_read(ip, pw, PRINTER_CFG_PATH)
            with open(dest, "wb") as f:
                f.write(data)
            self.status.set(f"Downloaded to: {dest}")
            messagebox.showinfo("Success", f"Saved to:\n{dest}")
        except Exception as e:
            self.status.set("Download failed")
            messagebox.showerror("Download failed", str(e))

    def upload(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp
        src = filedialog.askopenfilename(title="Select local printer.cfg", filetypes=[("Config", "*.cfg"), ("All files", "*.*")])
        if not src:
            return
        with open(src, "rb") as f:
            data = f.read()
        self.status.set("Uploading...")
        self._run_bg(self._upload_impl, ip, pw, data, src)

    def _upload_impl(self, ip, pw, data, src):
        try:
            ssh_exec_cat_write(ip, pw, PRINTER_CFG_PATH, data)
            self.status.set("Uploaded successfully")
            messagebox.showinfo("Success", f"Uploaded:\n{os.path.basename(src)}")
        except Exception as e:
            self.status.set("Upload failed")
            messagebox.showerror("Upload failed", str(e))

    def install_helper_from_github(self):
        vp = self._validate()
        if not vp:
            return
        ip, pw = vp

        prog = tk.Toplevel(self)
        prog.title("Installing Helper from GitHub")
        prog.geometry("720x420")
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
                    append_text("\nClone failed, retrying with SSL verify disabled...\n")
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
                messagebox.showinfo("Installed", f"Helper installed to:\n{GITHUB_DIR}\n\nUse 'Open Helper Menu' to run it.")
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
                    ssh_exec_cat_write(ip, pw, GITHUB_SCRIPT, data)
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
                    ssh_exec_cat_write(ip, pw, zip_remote, data)
                    rc, out, err = ssh_exec_simple(ip, pw, f'cd "{GITHUB_DIR}" && (unzip -o helper.zip || busybox unzip -o helper.zip)')
                    if rc != 0:
                        raise RuntimeError("Remote unzip failed. Ensure 'unzip' or 'busybox unzip' exists on the printer.")
                    ssh_exec_simple(ip, pw, f'rm -f "{zip_remote}"')
                    # Ensure helper.sh exists and is executable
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
            open_helper_menu_in_terminal(ip)
        threading.Thread(target=_open, daemon=True).start()

if __name__ == "__main__":
    try:
        import ctypes
        try:
            myappid = 'k1c.printercfg.tool.2.0'
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
        except Exception:
            pass
    except Exception:
        pass
    app = App()
    app.mainloop()
