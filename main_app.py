"""
VMFS6 Advanced Forensic Framework Ultra - Main Application
Integrates all deep forensic analysis tabs into a modern interface.
"""
import sys
import os
from PyQt5 import QtCore, QtGui, QtWidgets

# Import the new advanced tabs
from gui_tabs_new import (
    VMFSStructureTab,
    VMDKAnalyzerTab,
    EntropyVisualizerTab,
    DeletedRecoveryTab,
    NetworkArtifactsTab,
    ForensicDashboardTab
)

# Import new YARA/Volatility tab
from gui_tabs_yara_vol import YaraVolatilityTab

# Import OS Artifacts tab
from gui_tabs_os_artifacts import OSArtifactsTab

# Import Ransomware tab
from gui_tabs_ransomware import RansomwareAnalyzerTab

# Import the core mounter/viewer tabs
from gui_tabs_core import (
    VMFSBrowserTab,
    AdvancedHexViewerTab
)

# Import the Imager tab
from gui_tabs_imager import ForensicImagerTab

class MainWindow(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("VMFS6 Advanced Forensic Framework Ultra - By Anwar Yousef")
        self.resize(1350, 850)
        
        # Set custom logo icon explicitly
        icon_path = r"c:\Users\anwar\.gemini\antigravity\playground\ghost-orbit\logo.png"
        if os.path.exists(icon_path):
            self.setWindowIcon(QtGui.QIcon(icon_path))
        
        # Apply premium dark theme and fix tab clipping
        self.setStyleSheet("""
            QMainWindow { background-color: #11111b; }
            QWidget { color: #cdd6f4; font-family: 'Segoe UI', Arial, sans-serif; font-size: 13px; }
            
            QTabWidget::pane { border: 1px solid #313244; background: #1e1e2e; border-radius: 8px; margin-top: 5px; }
            QTabBar::tab { background: #313244; color: #a6adc8; padding: 10px 15px; margin: 2px; border-radius: 6px; font-weight: bold; font-size: 14px; min-width: 200px; min-height: 25px; }
            QTabBar::tab:selected { background: #89b4fa; color: #11111b; }
            QTabBar::tab:hover:!selected { background: #45475a; }
            
            QLineEdit, QComboBox, QPlainTextEdit, QTableWidget, QTreeWidget, QHeaderView::section {
                background-color: #1e1e2e;
                color: #cdd6f4;
                border: 1px solid #45475a;
                border-radius: 4px;
                padding: 6px;
                selection-background-color: #89b4fa;
                selection-color: #11111b;
            }
            QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus { border: 1px solid #89b4fa; }
            QHeaderView::section { background-color: #313244; font-weight: bold; }
            
            QPushButton { background-color: #313244; color: #cdd6f4; padding: 6px 15px; border-radius: 4px; font-weight: bold; }
            QPushButton:hover { background-color: #45475a; border: 1px solid #89b4fa; }
            QPushButton:pressed { background-color: #585b70; }
            
            QTreeWidget::item:selected, QTableWidget::item:selected {
                background-color: rgba(137, 180, 250, 0.3);
            }
            QTreeWidget::item:hover, QTableWidget::item:hover {
                background-color: rgba(255, 255, 255, 0.05);
            }
            QSplitter::handle { background-color: #313244; }
        """)

        # Central widget and layout
        central = QtWidgets.QWidget()
        self.setCentralWidget(central)
        lay = QtWidgets.QVBoxLayout(central)
        
        # Header
        header = QtWidgets.QLabel("🔬 VMFS6 Advanced Forensic Framework Ultra")
        header.setStyleSheet("font-size: 26px; font-weight: bold; color: #89b4fa; margin-top: 10px;")
        header.setAlignment(QtCore.Qt.AlignCenter)
        lay.addWidget(header)
        
        dev_label = QtWidgets.QLabel("Developed by: Anwar Yousef")
        dev_label.setStyleSheet("font-size: 15px; font-weight: bold; color: #a6e3a1; margin-bottom: 15px;")
        dev_label.setAlignment(QtCore.Qt.AlignCenter)
        lay.addWidget(dev_label)
        
        # Tabs container
        self.tabs = QtWidgets.QTabWidget()
        lay.addWidget(self.tabs)
        
        # Instantiate tabs
        self.tab_imager  = ForensicImagerTab()
        self.tab_browse  = VMFSBrowserTab()
        self.tab_hex     = AdvancedHexViewerTab()
        self.tab_vmfs    = VMFSStructureTab()
        self.tab_vmdk    = VMDKAnalyzerTab()
        self.tab_entropy = EntropyVisualizerTab()
        self.tab_deleted = DeletedRecoveryTab()
        self.tab_network = NetworkArtifactsTab()
        self.tab_dash    = ForensicDashboardTab()
        self.tab_yara    = YaraVolatilityTab()
        self.tab_os      = OSArtifactsTab()
        self.tab_rans    = RansomwareAnalyzerTab()
        
        # Connect logging signals
        self.tab_imager.log_signal.connect(self.log_message)
        self.tab_browse.log_signal.connect(self.log_message)
        self.tab_hex.log_signal.connect(self.log_message)
        self.tab_vmfs.log_signal.connect(self.log_message)
        self.tab_vmdk.log_signal.connect(self.log_message)
        self.tab_entropy.log_signal.connect(self.log_message)
        self.tab_deleted.log_signal.connect(self.log_message)
        self.tab_network.log_signal.connect(self.log_message)
        self.tab_dash.log_signal.connect(self.log_message)
        self.tab_yara.log_signal.connect(self.log_message)
        self.tab_os.log_signal.connect(self.log_message)
        
        # Add tabs to widget
        self.tabs.addTab(self.tab_imager, "💾 Forensic Imager")
        self.tabs.addTab(self.tab_browse, "📂 VMFS Mounter")
        self.tabs.addTab(self.tab_hex, "🔣 Hex Viewer")
        self.tabs.addTab(self.tab_vmfs, "🗂️ VMFS Structure")
        self.tabs.addTab(self.tab_vmdk, "🔍 VMDK Deep Analyzer")
        self.tabs.addTab(self.tab_entropy, "🌡️ Entropy Visualizer")
        self.tabs.addTab(self.tab_deleted, "🗑️ Deleted Recovery")
        self.tabs.addTab(self.tab_network, "🌐 Network Artifacts")
        self.tabs.addTab(self.tab_dash, "📊 Forensic Dashboard")
        self.tabs.addTab(self.tab_yara, "🦠 YARA / Volatility")
        self.tabs.addTab(self.tab_os, "🗃️ OS Artifacts (Reg/EVTX)")
        self.tabs.addTab(self.tab_rans, "☠️ Ransomware Analyzer")
        
        # Status Log Console
        self.log_console = QtWidgets.QPlainTextEdit()
        self.log_console.setReadOnly(True)
        self.log_console.setMaximumHeight(120)
        self.log_console.setStyleSheet("background-color: #0d0d14; color: #a6e3a1; font-family: Consolas, Courier New, monospace; font-size: 12px;")
        lay.addWidget(QtWidgets.QLabel("Console Log:"))
        lay.addWidget(self.log_console)
        
        self.log_message("System initialized. Welcome to VMFS6 Advanced Forensic Framework Ultra.")

    def log_message(self, msg: str):
        from datetime import datetime
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_console.appendPlainText(f"[{ts}] {msg}")
        # Scroll to bottom
        sb = self.log_console.verticalScrollBar()
        sb.setValue(sb.maximum())

def main():
    app = QtWidgets.QApplication(sys.argv)
    
    # Modern fusion style base
    app.setStyle("Fusion")
    
    # Optional: Font
    font = QtGui.QFont("Segoe UI", 10)
    app.setFont(font)
    
    window = MainWindow()
    window.show()
    sys.exit(app.exec_())

if __name__ == '__main__':
    main()
