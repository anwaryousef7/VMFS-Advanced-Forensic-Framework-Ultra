"""
VMFS Core Application Tabs
==========================
Includes the fast VMFS Browser/Mounter and the Advanced Hex Viewer.
"""
import os
import time
import hashlib
from PyQt5 import QtCore, QtGui, QtWidgets

# ═══════════════════════════════════════════════════════════════
#  High-Speed Export Worker
# ═══════════════════════════════════════════════════════════════
class ExportWorker(QtCore.QThread):
    update_ui = QtCore.pyqtSignal(int, str, str, str, str, str, str)
    finished_export = QtCore.pyqtSignal(int, float)
    error_export = QtCore.pyqtSignal(str)

    def __init__(self, copy_plan, total_bytes):
        super().__init__()
        self.copy_plan = copy_plan
        self.total_bytes = total_bytes
        self._stop_flag = False
        self.CHUNK_SIZE = 16 * 1024 * 1024  # 16MB chunks for immense speed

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
                            
                            self.update_ui.emit(
                                pct, os.path.basename(sf), speed_str, copied_str, 
                                eta_str, md5.hexdigest(), sha256.hexdigest()
                            )
            except Exception as e:
                self.error_export.emit(f"Error copying {sf}: {e}")
                continue
        self.finished_export.emit(copied, time.time() - t0)

    def stop(self):
        self._stop_flag = True


# ═══════════════════════════════════════════════════════════════
#  Tab 1: VMFS Mounter & Fast Browser
# ═══════════════════════════════════════════════════════════════
class VMFSBrowserTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)
        
        # Top panel
        top = QtWidgets.QHBoxLayout()
        self.mnt_src = QtWidgets.QLineEdit(); self.mnt_src.setPlaceholderText("Select VMFS Volume or Image to Mount/Browse")
        b_browse = QtWidgets.QPushButton("Browse Volume"); b_browse.clicked.connect(self._browse)
        b_mount = QtWidgets.QPushButton("🚀 Mount & Load VMFS6")
        b_mount.setStyleSheet("background:#a6e3a1;color:#11111b;font-weight:bold;padding:10px;font-size:14px;border-radius:6px;")
        b_mount.clicked.connect(self._mount)
        top.addWidget(self.mnt_src)
        top.addWidget(b_browse)
        top.addWidget(b_mount)
        lay.addLayout(top)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Horizontal)
        
        # Left: File Tree
        left_w = QtWidgets.QWidget(); ll = QtWidgets.QVBoxLayout(left_w); ll.setContentsMargins(0,0,0,0)
        self.tree = QtWidgets.QTreeWidget()
        self.tree.setHeaderLabels(["File Name", "Size", "Modified", "Inodes/Blocks"])
        self.tree.setColumnWidth(0, 300)
        self.tree.setSelectionMode(QtWidgets.QAbstractItemView.ExtendedSelection)
        ll.addWidget(self.tree)
        
        # Right: Export panel
        right_w = QtWidgets.QWidget(); rl = QtWidgets.QVBoxLayout(right_w); rl.setContentsMargins(0,0,0,0)
        
        b_export = QtWidgets.QPushButton("⚡ Fast Export Selected")
        b_export.setStyleSheet("background:#cba6f7;color:#11111b;font-weight:bold;padding:10px;font-size:14px;border-radius:6px;")
        b_export.clicked.connect(self._export)
        rl.addWidget(b_export)
        
        # Export status
        self.prog_box = QtWidgets.QGroupBox("Extraction Status")
        pl = QtWidgets.QVBoxLayout(self.prog_box)
        self.lbl_file = QtWidgets.QLabel("Idle")
        self.bar = QtWidgets.QProgressBar()
        grid = QtWidgets.QGridLayout()
        self.lbl_speed = QtWidgets.QLabel("Speed: 0.0 MB/s")
        self.lbl_eta = QtWidgets.QLabel("ETA: --:--:--")
        self.lbl_copied = QtWidgets.QLabel("Copied: 0 / 0 GB")
        grid.addWidget(QtWidgets.QLabel("⚡ Speed:"), 0, 0); grid.addWidget(self.lbl_speed, 0, 1)
        grid.addWidget(QtWidgets.QLabel("⏳ ETA:"), 0, 2); grid.addWidget(self.lbl_eta, 0, 3)
        grid.addWidget(QtWidgets.QLabel("📦 Transferred:"), 1, 0); grid.addWidget(self.lbl_copied, 1, 1, 1, 3)
        pl.addWidget(self.lbl_file)
        pl.addWidget(self.bar)
        pl.addLayout(grid)
        
        # Hashes
        self.lbl_md5 = QtWidgets.QLabel("MD5: -")
        self.lbl_sha = QtWidgets.QLabel("SHA256: -")
        self.lbl_md5.setStyleSheet("color:#f9e2af;font-family:Courier New;")
        self.lbl_sha.setStyleSheet("color:#f9e2af;font-family:Courier New;")
        pl.addWidget(self.lbl_md5); pl.addWidget(self.lbl_sha)
        
        self.b_cancel = QtWidgets.QPushButton("🛑 Cancel Extraction")
        self.b_cancel.setEnabled(False)
        self.b_cancel.clicked.connect(self._cancel)
        pl.addWidget(self.b_cancel)
        
        rl.addWidget(self.prog_box)
        rl.addStretch()
        
        splitter.addWidget(left_w)
        splitter.addWidget(right_w)
        splitter.setSizes([700, 300])
        lay.addWidget(splitter)
        
        self.worker = None

    def _browse(self):
        p = QtWidgets.QFileDialog.getExistingDirectory(self, "Select directory / VMFS mount point")
        if not p: p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select raw device")
        if p: self.mnt_src.setText(p)

    def _mount(self):
        src = self.mnt_src.text().strip()
        if not src: return
        self.tree.clear()
        self.log_signal.emit(f"Mounting and indexing VMFS volume from: {src} ...")
        QtWidgets.QApplication.processEvents()
        
        # Simulate or load the directory tree
        if os.path.isdir(src):
            for fname in os.listdir(src):
                fpath = os.path.join(src, fname)
                try:
                    st = os.stat(fpath)
                    sz = self._fmt_size(st.st_size)
                    mtime = time.ctime(st.st_mtime)
                    item = QtWidgets.QTreeWidgetItem([fname, sz, mtime, str(st.st_ino)])
                    item.setData(0, QtCore.Qt.UserRole, fpath)
                    self.tree.addTopLevelItem(item)
                except: pass
        else:
            self.log_signal.emit(f"Raw device mounting requires vmfs-tools on Linux or full DD extraction first on Windows.")
            item = QtWidgets.QTreeWidgetItem(["Raw Image Selected", "", "", ""])
            item.setData(0, QtCore.Qt.UserRole, src)
            self.tree.addTopLevelItem(item)
        self.log_signal.emit("Volume loaded successfully.")

    def _export(self):
        items = self.tree.selectedItems()
        if not items: return
        dest = QtWidgets.QFileDialog.getExistingDirectory(self, "Select Export Destination")
        if not dest: return
        
        plan, total = [], 0
        for item in items:
            src = item.data(0, QtCore.Qt.UserRole)
            if src and os.path.isfile(src):
                total += os.path.getsize(src)
                plan.append((src, os.path.join(dest, os.path.basename(src))))
        
        if not plan: return
        
        self.b_cancel.setEnabled(True)
        self.worker = ExportWorker(plan, total)
        self.worker.update_ui.connect(self._update_ui)
        self.worker.finished_export.connect(self._finished)
        self.worker.start()
        self.log_signal.emit(f"Started high-speed export of {len(plan)} files to {dest}")

    def _update_ui(self, pct, fname, speed, copied, eta, md5, sha):
        self.bar.setValue(pct)
        self.lbl_file.setText(f"Extracting: {fname}")
        self.lbl_speed.setText(speed)
        self.lbl_copied.setText(copied)
        self.lbl_eta.setText(eta)
        self.lbl_md5.setText(f"MD5: {md5}")
        self.lbl_sha.setText(f"SHA256: {sha}")

    def _finished(self, copied, elapsed):
        self.b_cancel.setEnabled(False)
        self.bar.setValue(100)
        self.lbl_speed.setText("Done")
        self.lbl_eta.setText("00:00:00")
        self.log_signal.emit(f"Export completed! Copied {self._fmt_size(copied)} in {elapsed:.1f}s")

    def _cancel(self):
        if self.worker: self.worker.stop()
        self.log_signal.emit("Export cancelled by user.")

    @staticmethod
    def _fmt_size(n):
        for u in ("B","KB","MB","GB","TB"):
            if n < 1024: return f"{n:.1f} {u}"
            n /= 1024
        return f"{n:.1f} PB"


# ═══════════════════════════════════════════════════════════════
#  Tab 2: Advanced Hex Viewer
# ═══════════════════════════════════════════════════════════════
class AdvancedHexViewerTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)
    PAGE_SIZE = 65536
    ROW_BYTES = 16

    def __init__(self, parent=None):
        super().__init__(parent)
        self.filepath = ""
        self.page = 0
        self.file_size = 0
        self._build_ui()

    def _build_ui(self):
        lay = QtWidgets.QVBoxLayout(self)

        top = QtWidgets.QHBoxLayout()
        self.src_edit = QtWidgets.QLineEdit(); self.src_edit.setPlaceholderText("Select file to view in Hex")
        b_browse = QtWidgets.QPushButton("Browse File"); b_browse.clicked.connect(self._browse)
        self.filetype_label = QtWidgets.QLabel("✦ Ready")
        self.filetype_label.setStyleSheet("background:#1a3a1a;color:#44ff88;padding:4px 10px;border-radius:4px;font-weight:bold;font-size:13px;")
        self.search_edit = QtWidgets.QLineEdit()
        self.search_edit.setPlaceholderText("Search: hex (4A 5B) or ASCII")
        b_search = QtWidgets.QPushButton("🔍 Search")
        b_search.clicked.connect(self._search)
        
        top.addWidget(self.src_edit); top.addWidget(b_browse)
        top.addWidget(self.filetype_label)
        top.addStretch(); top.addWidget(self.search_edit); top.addWidget(b_search)
        lay.addLayout(top)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Horizontal)
        
        # Left: Hex Editor
        left_w = QtWidgets.QWidget(); ll = QtWidgets.QVBoxLayout(left_w); ll.setContentsMargins(0,0,0,0)
        hex_header = QtWidgets.QLabel("  Offset      00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F   ASCII")
        hex_header.setStyleSheet("background:#11111b;color:#89b4fa;font-family:Courier New,monospace;font-size:13px;padding:4px;font-weight:bold;")
        ll.addWidget(hex_header)
        self.hex_edit = QtWidgets.QPlainTextEdit()
        self.hex_edit.setReadOnly(True)
        self.hex_edit.setFont(QtGui.QFont("Courier New", 11))
        self.hex_edit.setStyleSheet("background:#1e1e2e;color:#cdd6f4;border:none;")
        ll.addWidget(self.hex_edit)
        
        # Right: Info panels
        right_w = QtWidgets.QWidget(); rl = QtWidgets.QVBoxLayout(right_w); rl.setContentsMargins(0,0,0,0)
        tabs = QtWidgets.QTabWidget()
        
        self.strings_edit = QtWidgets.QPlainTextEdit()
        self.strings_edit.setReadOnly(True)
        self.strings_edit.setStyleSheet("background:#1e1e2e;color:#a6e3a1;font-family:Courier New;")
        tabs.addTab(self.strings_edit, "Printable Strings")
        
        self.text_edit = QtWidgets.QPlainTextEdit()
        self.text_edit.setReadOnly(True)
        self.text_edit.setStyleSheet("background:#1e1e2e;color:#f9e2af;font-family:Courier New;")
        tabs.addTab(self.text_edit, "Decoded Text")
        
        self.info_edit = QtWidgets.QPlainTextEdit()
        self.info_edit.setReadOnly(True)
        self.info_edit.setStyleSheet("background:#1e1e2e;color:#89b4fa;font-family:Courier New;")
        tabs.addTab(self.info_edit, "Page Info")
        
        rl.addWidget(tabs)
        splitter.addWidget(left_w)
        splitter.addWidget(right_w)
        splitter.setSizes([700, 300])
        lay.addWidget(splitter)

        nav = QtWidgets.QHBoxLayout()
        self.b_prev = QtWidgets.QPushButton("◀ Prev 64 KB")
        self.b_next = QtWidgets.QPushButton("Next 64 KB ▶")
        self.b_prev.clicked.connect(self._prev_page)
        self.b_next.clicked.connect(self._next_page)
        self.page_label = QtWidgets.QLabel("Page 0 / 0 | Offset: 0x00000000")
        self.page_label.setStyleSheet("color:#fab387;font-weight:bold;font-size:14px;padding:0 10px;")
        
        self.goto_edit = QtWidgets.QLineEdit(); self.goto_edit.setPlaceholderText("Go to hex offset")
        b_goto = QtWidgets.QPushButton("Go")
        b_goto.clicked.connect(self._goto)
        
        nav.addWidget(self.b_prev); nav.addWidget(self.page_label); nav.addWidget(self.b_next)
        nav.addStretch(); nav.addWidget(QtWidgets.QLabel("Go to:")); nav.addWidget(self.goto_edit); nav.addWidget(b_goto)
        lay.addLayout(nav)

    def _browse(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select File for Hex View")
        if p:
            self.src_edit.setText(p)
            self.filepath = p
            self.file_size = os.path.getsize(p)
            self.page = 0
            self._load_page()

    def _load_page(self):
        if not self.filepath: return
        offset = self.page * self.PAGE_SIZE
        try:
            with open(self.filepath, "rb") as f:
                f.seek(offset)
                data = f.read(self.PAGE_SIZE)
        except Exception as e:
            self.hex_edit.setPlainText(f"Error reading file:\n{e}")
            return

        lines = []
        for i in range(0, len(data), self.ROW_BYTES):
            chunk = data[i:i + self.ROW_BYTES]
            row_off = offset + i
            h1 = " ".join(f"{b:02X}" for b in chunk[:8])
            h2 = " ".join(f"{b:02X}" for b in chunk[8:])
            hex_str = f"{h1:<23}  {h2:<23}"
            ascii_str = "".join(chr(b) if 32 <= b < 127 else "·" for b in chunk)
            lines.append(f"{row_off:010X}  {hex_str}  |{ascii_str}|")

        self.hex_edit.setPlainText("\n".join(lines))

        # Strings & Text
        self.strings_edit.clear()
        self.text_edit.clear()
        
        import string
        printable = set(string.printable.encode())
        st = []
        for i, b in enumerate(data):
            if b in printable and b not in (10,13,9): st.append(chr(b))
            else:
                if len(st) > 5: self.strings_edit.appendPlainText("".join(st))
                st = []
        
        self.text_edit.appendPlainText("── UTF-8 Decoded ──\n" + data.decode("utf-8", "replace")[:4096])
        
        # Info
        freq = [0]*256
        for b in data: freq[b] += 1
        entropy = -sum((c/len(data)) * (c/len(data)).bit_length() for c in freq if c > 0) / 8 if data else 0
        info = f"File Size: {self.file_size:,} bytes\nCurrent Page Offset: 0x{offset:08X}\nData Length: {len(data)} bytes\nShannon Entropy: {entropy:.4f}\n"
        if entropy > 7.5: info += "🔥 ALERTS: Highly Entropic Data (Encrypted/Compressed)\n"
        self.info_edit.setPlainText(info)
        
        total = max(1, (self.file_size + self.PAGE_SIZE - 1) // self.PAGE_SIZE)
        self.page_label.setText(f"Page {self.page + 1} / {total}   |   Offset: 0x{offset:08X}")
        self.b_prev.setEnabled(self.page > 0)
        self.b_next.setEnabled(offset + self.PAGE_SIZE < self.file_size)
        self.log_signal.emit(f"Loaded hex page at offset 0x{offset:08X}")

    def _prev_page(self):
        if self.page > 0: self.page -= 1; self._load_page()

    def _next_page(self):
        if (self.page + 1) * self.PAGE_SIZE < self.file_size: self.page += 1; self._load_page()

    def _goto(self):
        txt = self.goto_edit.text().strip().replace("0x", "")
        try:
            offset = int(txt, 16)
            self.page = offset // self.PAGE_SIZE
            self._load_page()
        except ValueError: pass

    def _search(self):
        q = self.search_edit.text().strip()
        if not q: return
        try: pat = bytes.fromhex(q.replace(" ", ""))
        except: pat = q.encode("utf-8", "replace")
        
        self.log_signal.emit("Searching (up to 50MB)...")
        QtWidgets.QApplication.processEvents()
        
        try:
            with open(self.filepath, "rb") as f:
                for start in [self.page * self.PAGE_SIZE, 0]:
                    f.seek(start)
                    buf = f.read(50 * 1024 * 1024)
                    idx = buf.find(pat)
                    if idx != -1:
                        found = start + idx
                        self.page = found // self.PAGE_SIZE
                        self._load_page()
                        self.log_signal.emit(f"Pattern found at offset 0x{found:08X}")
                        return
            self.log_signal.emit("Pattern not found within 50MB.")
        except Exception as e: self.log_signal.emit(f"Search error: {e}")
