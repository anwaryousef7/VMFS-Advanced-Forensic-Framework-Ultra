import os
import sys
import subprocess
import time
import re
import struct
import csv
import hashlib
import psutil
from PyQt5 import QtCore, QtGui, QtWidgets

# ═══════════════════════════ Workers & Threads ════════════════════════════

class WorkerThread(QtCore.QThread):
    progress_changed = QtCore.pyqtSignal(int)
    log_message      = QtCore.pyqtSignal(str)
    finished_ok      = QtCore.pyqtSignal()
    finished_error   = QtCore.pyqtSignal(str)

    def __init__(self, target):
        super().__init__()
        self._target    = target
        self._stop_flag = False

    def run(self):
        try:
            self._target(self)
            self.finished_ok.emit()
        except Exception as exc:
            self.finished_error.emit(str(exc))

    def stop(self):
        self._stop_flag = True

    @property
    def stopped(self):
        return self._stop_flag


class ExportWorker(QtCore.QThread):
    update_ui = QtCore.pyqtSignal(int, str, str, str, str, str, str)
    finished_export = QtCore.pyqtSignal(int, float)
    error_export = QtCore.pyqtSignal(str)

    def __init__(self, copy_plan, total_bytes):
        super().__init__()
        self.copy_plan = copy_plan
        self.total_bytes = total_bytes
        self._stop_flag = False
        self.CHUNK_SIZE = 16 * 1024 * 1024  

    def run(self):
        copied = 0
        t0 = time.time()
        for sf, df in self.copy_plan:
            if self._stop_flag: break
            try:
                os.makedirs(os.path.dirname(os.path.abspath(df)), exist_ok=True)
                md5, sha256 = hashlib.md5(), hashlib.sha256()
                with open(sf, "rb", buffering=0) as fin, open(df, "wb", buffering=0) as fout:
                    while True:
                        if self._stop_flag: break
                        data = fin.read(self.CHUNK_SIZE)
                        if not data: break
                        fout.write(data)
                        md5.update(data)
                        sha256.update(data)
                        copied += len(data)

                        elapsed = time.time() - t0
                        if elapsed > 0.5:
                            speed_bps = copied / elapsed
                            speed_str = f"{speed_bps / 1024**2:.1f} MB/s"
                            eta_sec = (self.total_bytes - copied) / speed_bps if speed_bps > 0 else 0
                            m, s = divmod(int(eta_sec), 60)
                            h, m = divmod(m, 60)
                            eta_str = f"{h:02d}:{m:02d}:{s:02d}"
                            pct = min(int(copied * 100 / self.total_bytes), 99) if self.total_bytes else 0
                            copied_str = f"{copied/1024**3:.2f} GB / {self.total_bytes/1024**3:.2f} GB"
                            
                            self.update_ui.emit(pct, os.path.basename(sf), speed_str, copied_str, eta_str, md5.hexdigest(), sha256.hexdigest())
            except Exception as e:
                self.error_export.emit(f"Error copying {sf}: {e}")
                continue
        self.finished_export.emit(copied, time.time() - t0)

    def stop(self):
        self._stop_flag = True
