# ===============================================================
#  Tab 14: YARA Scanner & RAM Volatility
# ===============================================================
import sys
import os
from PyQt5 import QtCore, QtGui, QtWidgets
class YaraVolatilityTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)
        
        # Source Selection
        top = QtWidgets.QHBoxLayout()
        self.src_edit = QtWidgets.QLineEdit()
        self.src_edit.setPlaceholderText("Path to .vmem, .vmsn, or any file for YARA/Vol scanning")
        b_browse = QtWidgets.QPushButton("Browse")
        b_browse.clicked.connect(self._browse)
        top.addWidget(QtWidgets.QLabel("Target File:"))
        top.addWidget(self.src_edit)
        top.addWidget(b_browse)
        lay.addLayout(top)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Vertical)

        # Top section: YARA Scanner
        yara_w = QtWidgets.QGroupBox("YARA Advanced Scanner")
        yl = QtWidgets.QVBoxLayout(yara_w)
        y_top = QtWidgets.QHBoxLayout()
        self.yara_rules = QtWidgets.QLineEdit()
        self.yara_rules.setPlaceholderText("Path to .yar rule file or folder")
        b_browse_rule = QtWidgets.QPushButton("Browse Rules")
        b_browse_rule.clicked.connect(self._browse_yara)
        b_yara_scan = QtWidgets.QPushButton("🦠 Run YARA Scan")
        b_yara_scan.setStyleSheet("background:#f38ba8;color:#11111b;font-weight:bold;padding:6px;border-radius:4px;")
        b_yara_scan.clicked.connect(self._scan_yara)
        y_top.addWidget(QtWidgets.QLabel("Rules:"))
        y_top.addWidget(self.yara_rules); y_top.addWidget(b_browse_rule); y_top.addWidget(b_yara_scan)
        yl.addLayout(y_top)
        
        self.yara_table = QtWidgets.QTableWidget()
        self.yara_table.setColumnCount(3)
        self.yara_table.setHorizontalHeaderLabels(["Rule Match", "Tags", "String Hits"])
        self.yara_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        yl.addWidget(self.yara_table)
        splitter.addWidget(yara_w)

        # Bottom section: Volatility 3
        vol_w = QtWidgets.QGroupBox("Volatility 3 RAM Analysis Hooks")
        vl = QtWidgets.QVBoxLayout(vol_w)
        v_top = QtWidgets.QHBoxLayout()
        self.vol_plugin = QtWidgets.QComboBox()
        self.vol_plugin.addItems(["windows.info", "windows.pslist", "windows.netstat", "windows.malfind", "linux.bash", "linux.pslist", "mac.pslist"])
        b_vol_run = QtWidgets.QPushButton("🧠 Run Volatility Plugin")
        b_vol_run.setStyleSheet("background:#cba6f7;color:#11111b;font-weight:bold;padding:6px;border-radius:4px;")
        b_vol_run.clicked.connect(self._run_vol)
        v_top.addWidget(QtWidgets.QLabel("Plugin:"))
        v_top.addWidget(self.vol_plugin)
        v_top.addWidget(b_vol_run)
        v_top.addStretch()
        vl.addLayout(v_top)
        
        self.vol_out = QtWidgets.QPlainTextEdit()
        self.vol_out.setStyleSheet("background:#1e1e2e;color:#a6e3a1;font-family:Courier New;")
        self.vol_out.setReadOnly(True)
        vl.addWidget(self.vol_out)
        splitter.addWidget(vol_w)

        lay.addWidget(splitter)
        self._vol_process = QtCore.QProcess(self)
        self._vol_process.readyReadStandardOutput.connect(self._read_vol_out)
        self._vol_process.readyReadStandardError.connect(self._read_vol_err)
        self._vol_process.finished.connect(lambda: self.log_signal.emit("Volatility scan completed."))

    def _browse(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select target")
        if p: self.src_edit.setText(p)

    def _browse_yara(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select YARA rule", "", "YARA (*.yar *.yara);;All (*)")
        if p: self.yara_rules.setText(p)

    def _scan_yara(self):
        try:
            import yara
        except ImportError:
            QtWidgets.QMessageBox.critical(self, "YARA Missing", "yara-python is not installed. Run 'pip install yara-python'")
            return
            
        src = self.src_edit.text().strip()
        rules_path = self.yara_rules.text().strip()
        if not src or not rules_path or not os.path.exists(src) or not os.path.exists(rules_path):
            return
            
        self.log_signal.emit("Compiling YARA rules...")
        try:
            compiled = yara.compile(filepath=rules_path)
            self.log_signal.emit(f"Scanning target with YARA...")
            QtWidgets.QApplication.processEvents()
            matches = compiled.match(src)
            self.yara_table.setRowCount(0)
            
            for m in matches:
                row = self.yara_table.rowCount(); self.yara_table.insertRow(row)
                self.yara_table.setItem(row, 0, QtWidgets.QTableWidgetItem(m.rule))
                self.yara_table.setItem(row, 1, QtWidgets.QTableWidgetItem(", ".join(m.tags)))
                strs = set(s[2].decode(errors='replace') for s in m.strings)
                self.yara_table.setItem(row, 2, QtWidgets.QTableWidgetItem(" | ".join(strs)[:200]))
                
            self.log_signal.emit(f"YARA scan complete. {len(matches)} matches found.")
        except Exception as e:
            self.log_signal.emit(f"YARA Error: {str(e)}")

    def _run_vol(self):
        src = self.src_edit.text().strip()
        if not src or not os.path.exists(src): return
        
        # Volatility 3 'vol' or 'vol.py'
        plugin = self.vol_plugin.currentText()
        cmd = "vol" if sys.platform != "win32" else "vol.exe" # assuming default pip install
        
        args = ["-f", src, plugin]
        
        self.vol_out.clear()
        self.log_signal.emit(f"Starting Volatility 3: {cmd} {' '.join(args)}")
        self._vol_process.start(cmd, args)

    def _read_vol_out(self):
        out = self._vol_process.readAllStandardOutput().data().decode(errors='replace')
        self.vol_out.appendPlainText(out)

    def _read_vol_err(self):
        err = self._vol_process.readAllStandardError().data().decode(errors='replace')
        self.vol_out.appendPlainText(err)
