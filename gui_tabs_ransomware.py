# ===============================================================
#  Tab 16: Ransomware Analyzer & Decryptor Simulator
# ===============================================================
import os
import math
from PyQt5 import QtCore, QtGui, QtWidgets
from forensic_engine import EntropyAnalyzer

class RansomwareAnalyzerTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)

        top = QtWidgets.QHBoxLayout()
        self.src_edit = QtWidgets.QLineEdit()
        self.src_edit.setPlaceholderText("Path to infected `.vmdk-flat` or `.args` file")
        b_br = QtWidgets.QPushButton("Browse File")
        b_br.clicked.connect(self._browse)
        
        b_scan = QtWidgets.QPushButton("☢️ Deep Analyze Ransomware")
        b_scan.setStyleSheet("background:#f38ba8;color:#11111b;font-weight:bold;padding:6px;border-radius:4px;")
        b_scan.clicked.connect(self._scan_ransomware)
        
        top.addWidget(QtWidgets.QLabel("Target VMDK:"))
        top.addWidget(self.src_edit)
        top.addWidget(b_br)
        top.addWidget(b_scan)
        lay.addLayout(top)
        
        # Results area
        self.results_txt = QtWidgets.QTextEdit()
        self.results_txt.setReadOnly(True)
        self.results_txt.setStyleSheet("background:#1e1e2e; color:#f9e2af; font-family:Courier New; font-size:13px;")
        lay.addWidget(self.results_txt)

    def _browse(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select Infected File", "", "All Files (*)")
        if p: self.src_edit.setText(p)

    def _scan_ransomware(self):
        path = self.src_edit.text().strip()
        if not path or not os.path.exists(path): return
        
        self.results_txt.clear()
        self._append_res(f"Starting Ransomware Heuristics Scan on: {os.path.basename(path)}")
        self._append_res("="*60)
        QtWidgets.QApplication.processEvents()
        
        fsize = os.path.getsize(path)
        self._append_res(f"[i] File Size: {fsize / 1024**2:.2f} MB")
        
        # 1. ESXiArgs Parameter Extraction (if file is < 10KB it might be the .args or .msg)
        if fsize < 50000:
            self._analyze_args_file(path)
        else:
            self._analyze_vmdk_encryption(path, fsize)
            
    def _analyze_args_file(self, path):
        try:
            with open(path, "rb") as f:
                data = f.read()
            self._append_res(f"[i] Small file detected. Attempting to extract RSA parameters...")
            
            # Simple heuristic for ESXiArgs pub key: 
            # Often contains 'BEGIN PUBLIC KEY'
            if b"BEGIN PUBLIC KEY" in data:
                self._append_res("\n[!] FOUND POTENTIAL RSA PUBLIC KEY IN FILE!")
                idx1 = data.find(b"-----BEGIN")
                idx2 = data.find(b"-----END PUBLIC KEY-----")
                if idx1 != -1 and idx2 != -1:
                    key = data[idx1:idx2+24].decode('utf-8')
                    self._append_res(key)
            else:
                self._append_res("[-] No clear RSA Public Key markers found.")
                
            # Heuristic for Akira / Babuk strings
            if b"akira" in data.lower() or b"babuk" in data.lower():
                self._append_res("[!] WARNING: Signature match for Akira/Babuk ESXi variant.")
                
        except Exception as e:
            self._append_res(f"[x] Error reading file: {str(e)}")

    def _analyze_vmdk_encryption(self, path, fsize):
        # 2. Entropy analysis for Partial Encryption limits (Like ESXiArgs encrypting 1MB steps)
        # ESXiArgs typically encrypts the first X MB, or steps size=1MB, step=1MB
        
        self._append_res("\n[+] Initiating Partial Encryption Entropy Scan...")
        self.log_signal.emit("Scanning VMDK for encryption chunks...")
        QtWidgets.QApplication.processEvents()
        
        chunk_size = 1048576 # 1 MB chunks
        max_chunks = min(50, fsize // chunk_size) # check first 50MB
        
        high_entropy_chunks = 0
        total_tested = 0
        
        try:
            with open(path, "rb") as f:
                for i in range(max_chunks):
                    data = f.read(chunk_size)
                    if not data: break
                    
                    total_tested += 1
                    ent = EntropyAnalyzer.shannon_entropy(data)
                    
                    if ent > 7.9:
                        high_entropy_chunks += 1
                        if i < 5:  # Detail the first few blocks
                            self._append_res(f"    Block {i} (0x{i*chunk_size:X}): ENCRYPTED (Entropy: {ent:.4f})")
                    else:
                        if i < 5:
                            self._append_res(f"    Block {i} (0x{i*chunk_size:X}): PLAINTEXT (Entropy: {ent:.4f})")
                            
            self._append_res(f"\n[+] Scan of first {total_tested} MB complete.")
            self._append_res(f"    Encrypted Chunks Found: {high_entropy_chunks}/{total_tested}")
            
            if high_entropy_chunks > 0 and high_entropy_chunks < total_tested:
                self._append_res("\n[!] DIAGNOSIS: PARTIAL INTERMITTENT ENCRYPTION DETECTED (ESXiArgs behavior)")
                self._append_res("    The ransomware did not encrypt the entire file. Data recovery of unencrypted blocks is highly feasible using the Native VMFS Extractor.")
            elif high_entropy_chunks == total_tested:
                self._append_res("\n[!] DIAGNOSIS: FULL ENCRYPTION DETECTED (Akira/Babuk behavior)")
                self._append_res("    The entire scanned header is heavily encrypted. File carving will be extremely difficult.")
            else:
                self._append_res("\n[-] DIAGNOSIS: NORMAL / UNENCRYPTED")
                self._append_res("    No significant encryption detected in the header.")
                
        except Exception as e:
            self._append_res(f"[x] Entropy scan failed: {str(e)}")

    def _append_res(self, txt):
        self.results_txt.append(txt)
