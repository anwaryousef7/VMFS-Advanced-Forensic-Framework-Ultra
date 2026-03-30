"""
Forensic Disk Imager Tab
========================
Allows bit-by-bit imaging of physical drives, logical volumes, or files to RAW/DD formats
with live cryptographic hashing (MD5, SHA256).
"""
import sys
import os
import time
import hashlib
from PyQt5 import QtCore, QtGui, QtWidgets
import psutil

class ImagerWorker(QtCore.QThread):
    update_ui = QtCore.pyqtSignal(int, str, str, str, str, str)  # pct, speed, copied, eta, md5, sha
    finished = QtCore.pyqtSignal(int, float)
    error = QtCore.pyqtSignal(str)

    def __init__(self, src, dest, block_size, split_size=0):
        super().__init__()
        self.src = src
        self.dest = dest
        self.block_size = block_size
        self.split_size = split_size  # 0 for single file
        self._stop_flag = False

    def run(self):
        try:
            # Determine source size
            src_size = 0
            if os.path.exists(self.src):
                src_size = os.path.getsize(self.src)
            elif sys.platform == 'win32' and self.src.startswith(r'\\.\PhysicalDrive'):
                import subprocess
                cmd = f'wmic diskdrive where Name="{self.src.replace(chr(92), chr(92)*2)}" get Size /value'
                try:
                    out = subprocess.check_output(cmd, shell=True).decode()
                    for line in out.splitlines():
                        if 'size=' in line.lower():
                            src_size = int(line.split('=')[1].strip())
                            break
                except: pass
            
            if src_size == 0:
                self.error.emit("Could not determine source size. Attempting stream copy without ETA.")

            md5, sha256 = hashlib.md5(), hashlib.sha256()
            copied = 0
            t0 = time.time()
            chunk_num = 0
            
            def get_dest_path():
                if self.split_size == 0: return self.dest
                base, ext = os.path.splitext(self.dest)
                return f"{base}.{chunk_num:03d}{ext}"

            current_dest = get_dest_path()
            fout = open(current_dest, "wb", buffering=0)
            written_to_current = 0

            with open(self.src, "rb", buffering=0) as fin:
                while True:
                    if self._stop_flag: break
                    data = fin.read(self.block_size)
                    if not data: break
                    
                    if self.split_size > 0 and written_to_current + len(data) > self.split_size:
                        fout.close()
                        chunk_num += 1
                        current_dest = get_dest_path()
                        fout = open(current_dest, "wb", buffering=0)
                        written_to_current = 0

                    fout.write(data)
                    written_to_current += len(data)
                    md5.update(data)
                    sha256.update(data)
                    copied += len(data)

                    elapsed = time.time() - t0
                    if elapsed > 0.5:
                        speed_bps = copied / elapsed
                        speed_str = f"{speed_bps / 1024**2:.1f} MB/s"
                        
                        eta_str = "--:--:--"
                        if src_size > 0 and speed_bps > 0:
                            eta_sec = (src_size - copied) / speed_bps
                            if eta_sec > 31536000:  # > 1 Year (e.g. stalled massive disk)
                                eta_str = "> 1 Year"
                            else:
                                h, m = divmod(int(eta_sec), 3600)
                                m, s = divmod(m, 60)
                                eta_str = f"{int(h):02d}:{int(m):02d}:{int(s):02d}"
                        
                        pct = int(copied * 100 / src_size) if src_size else 0
                        cp_str = f"{copied/1024**3:.2f} GB / {src_size/1024**3:.2f} GB" if src_size else f"{copied/1024**3:.2f} GB"
                        
                        self.update_ui.emit(min(pct, 99), speed_str, cp_str, eta_str, md5.hexdigest(), sha256.hexdigest())

            fout.close()
            # Final hash emission
            self.update_ui.emit(100, "Done", f"{copied/1024**3:.2f} GB", "00:00:00", md5.hexdigest(), sha256.hexdigest())
            self.finished.emit(copied, time.time() - t0)
            
        except Exception as e:
            self.error.emit(str(e))

    def stop(self):
        self._stop_flag = True

class ForensicImagerTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)

        # Settings Box
        setup_box = QtWidgets.QGroupBox("Image Acquisition Settings")
        sl = QtWidgets.QGridLayout(setup_box)
        
        self.cb_drives = QtWidgets.QComboBox()
        self.b_refresh = QtWidgets.QPushButton("Refresh Drives")
        self.b_refresh.clicked.connect(self._load_drives)
        
        self.dest_edit = QtWidgets.QLineEdit()
        b_dest = QtWidgets.QPushButton("Browse Destination")
        b_dest.clicked.connect(self._browse_dest)
        
        self.format_cb = QtWidgets.QComboBox()
        self.format_cb.addItems(["RAW / DD (Single File)", "RAW / DD (Split 2GB chunks)"])
        
        self.block_cb = QtWidgets.QComboBox()
        self.block_cb.addItems(["4 MB", "8 MB", "16 MB", "32 MB", "64 MB", "128 MB", "256 MB"])
        self.block_cb.setCurrentIndex(4)  # Default to 64 MB

        sl.addWidget(QtWidgets.QLabel("Source Drive:"), 0, 0)
        sl.addWidget(self.cb_drives, 0, 1)
        sl.addWidget(self.b_refresh, 0, 2)
        
        sl.addWidget(QtWidgets.QLabel("Destination File:"), 1, 0)
        sl.addWidget(self.dest_edit, 1, 1)
        sl.addWidget(b_dest, 1, 2)
        
        sl.addWidget(QtWidgets.QLabel("Output Format:"), 2, 0)
        sl.addWidget(self.format_cb, 2, 1, 1, 2)
        
        sl.addWidget(QtWidgets.QLabel("Block Size:"), 3, 0)
        sl.addWidget(self.block_cb, 3, 1, 1, 2)
        lay.addWidget(setup_box)

        # Action Buttons
        act_box = QtWidgets.QHBoxLayout()
        self.b_start = QtWidgets.QPushButton("🚀 Start Bit-Stream Imaging")
        self.b_start.setStyleSheet("background:#f38ba8;color:#11111b;font-weight:bold;padding:12px;font-size:15px;border-radius:6px;")
        self.b_start.clicked.connect(self._start_imaging)
        
        self.b_cancel = QtWidgets.QPushButton("🛑 Abort")
        self.b_cancel.setEnabled(False)
        self.b_cancel.clicked.connect(self._cancel)
        
        act_box.addWidget(self.b_start, 3)
        act_box.addWidget(self.b_cancel, 1)
        lay.addLayout(act_box)

        # Status panel
        self.prog_box = QtWidgets.QGroupBox("Live Acquisition Status")
        pl = QtWidgets.QVBoxLayout(self.prog_box)
        
        self.bar = QtWidgets.QProgressBar()
        pl.addWidget(self.bar)
        
        grid = QtWidgets.QGridLayout()
        self.lbl_speed = QtWidgets.QLabel("Speed: 0.0 MB/s")
        self.lbl_eta = QtWidgets.QLabel("ETA: --:--:--")
        self.lbl_copied = QtWidgets.QLabel("Copied: 0 GB")
        grid.addWidget(QtWidgets.QLabel("⚡ Speed:"), 0, 0); grid.addWidget(self.lbl_speed, 0, 1)
        grid.addWidget(QtWidgets.QLabel("⏳ ETA:"), 0, 2); grid.addWidget(self.lbl_eta, 0, 3)
        grid.addWidget(QtWidgets.QLabel("📦 Acquired:"), 1, 0); grid.addWidget(self.lbl_copied, 1, 1, 1, 3)
        pl.addLayout(grid)
        
        # Crypto Hashes
        self.lbl_md5 = QtWidgets.QLabel("MD5: -")
        self.lbl_sha = QtWidgets.QLabel("SHA256: -")
        self.lbl_md5.setStyleSheet("color:#f9e2af;font-family:Courier New;font-size:13px;")
        self.lbl_sha.setStyleSheet("color:#f9e2af;font-family:Courier New;font-size:13px;")
        pl.addWidget(self.lbl_md5); pl.addWidget(self.lbl_sha)
        
        lay.addWidget(self.prog_box)
        lay.addStretch()
        
        self.worker = None
        self._load_drives()

    def _load_drives(self):
        self.cb_drives.clear()
        self.cb_drives.addItem("Select a source...")
        try:
            import win32api
            drives = win32api.GetLogicalDriveStrings().split('\\x00')[:-1]
            for d in drives:
                if d: self.cb_drives.addItem(f"Logical: {d}")
        except: pass

        if sys.platform == 'win32':
            import subprocess
            try:
                out = subprocess.check_output('wmic diskdrive get DeviceID,Model,Size /format:csv', shell=True, stderr=subprocess.DEVNULL).decode()
                for line in out.splitlines()[2:]:
                    parts = line.split(',')
                    if len(parts) >= 4:
                        self.cb_drives.addItem(f"{parts[1]}   |   {parts[2]}   |   {int(parts[3])//1024**3} GB")
            except:
                for i in range(4): self.cb_drives.addItem(rf"\\.\PhysicalDrive{i}")

    def _browse_dest(self):
        p, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save Image As", "image.dd", "Raw Image (*.dd *.img);;All Files (*)")
        if p: self.dest_edit.setText(p)

    def _start_imaging(self):
        src_text = self.cb_drives.currentText()
        if "Select" in src_text: return
        
        # Extract path
        src = src_text.split(" | ")[0].strip() if "|" in src_text else src_text.replace("Logical: ", "")
        dest = self.dest_edit.text()
        if not dest: return

        bs_str = self.block_cb.currentText().split()[0]
        block_size = int(bs_str) * 1024 * 1024
        
        split = 0
        if "Split" in self.format_cb.currentText():
            split = 2 * 1024 * 1024 * 1024  # 2GB

        self.b_start.setEnabled(False)
        self.b_cancel.setEnabled(True)
        self.worker = ImagerWorker(src, dest, block_size, split)
        self.worker.update_ui.connect(self._update_progress)
        self.worker.finished.connect(self._finished)
        self.worker.error.connect(self._error)
        self.worker.start()
        self.log_signal.emit(f"Started bit-stream imaging: {src} -> {dest}")

    def _update_progress(self, pct, speed, copied, eta, md5, sha):
        self.bar.setValue(pct)
        self.lbl_speed.setText(speed)
        self.lbl_copied.setText(copied)
        self.lbl_eta.setText(eta)
        self.lbl_md5.setText(f"MD5: {md5}")
        self.lbl_sha.setText(f"SHA256: {sha}")

    def _finished(self, copied, elapsed):
        self.b_start.setEnabled(True)
        self.b_cancel.setEnabled(False)
        self.log_signal.emit(f"Imaging completed successfully! Acquired {copied/1024**3:.2f} GB in {elapsed:.1f} sec.")
        
        # Generate summary 
        sum_path = self.dest_edit.text() + ".txt"
        with open(sum_path, 'w') as f:
            f.write(f"Forensic Acquisition Summary\n")
            f.write(f"Source: {self.cb_drives.currentText()}\n")
            f.write(f"Acquired: {time.ctime()}\n")
            f.write(f"Total Bytes: {copied}\n")
            f.write(f"{self.lbl_md5.text()}\n")
            f.write(f"{self.lbl_sha.text()}\n")
        self.log_signal.emit(f"Verification log saved to {sum_path}")

    def _error(self, err):
        self.b_start.setEnabled(True)
        self.b_cancel.setEnabled(False)
        self.log_signal.emit(f"Imaging error: {err}")

    def _cancel(self):
        if self.worker: self.worker.stop()
        self.log_signal.emit("Imaging aborted by user.")
