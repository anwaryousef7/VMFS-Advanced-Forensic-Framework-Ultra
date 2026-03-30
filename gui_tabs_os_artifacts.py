# ===============================================================
#  Tab 15: OS Artifact Viewer (Registry & EVTX)
# ===============================================================
import traceback
from PyQt5 import QtCore, QtGui, QtWidgets

class OSArtifactsTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)

        # Tabs for Artifact Types
        self.sub_tabs = QtWidgets.QTabWidget()
        lay.addWidget(self.sub_tabs)

        # -- Registry Sub-Tab --
        reg_w = QtWidgets.QWidget()
        rl = QtWidgets.QVBoxLayout(reg_w)
        
        rtop = QtWidgets.QHBoxLayout()
        self.reg_src = QtWidgets.QLineEdit(); self.reg_src.setPlaceholderText("Path to Registry Hive (e.g. NTUSER.DAT, SYSTEM)")
        b_reg_br = QtWidgets.QPushButton("Browse Hive")
        b_reg_br.clicked.connect(self._browse_reg)
        b_reg_ld = QtWidgets.QPushButton("🔍 Load Hive")
        b_reg_ld.setStyleSheet("background:#89b4fa;color:#11111b;font-weight:bold;")
        b_reg_ld.clicked.connect(self._load_registry)
        
        rtop.addWidget(self.reg_src); rtop.addWidget(b_reg_br); rtop.addWidget(b_reg_ld)
        rl.addLayout(rtop)

        # Tree and values
        self.reg_split = QtWidgets.QSplitter(QtCore.Qt.Horizontal)
        self.reg_tree = QtWidgets.QTreeWidget()
        self.reg_tree.setHeaderLabel("Registry Keys")
        self.reg_tree.itemSelectionChanged.connect(self._on_reg_select)
        
        self.reg_vals = QtWidgets.QTableWidget()
        self.reg_vals.setColumnCount(3)
        self.reg_vals.setHorizontalHeaderLabels(["Value Name", "Type", "Data"])
        self.reg_vals.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        
        self.reg_split.addWidget(self.reg_tree)
        self.reg_split.addWidget(self.reg_vals)
        self.reg_split.setSizes([300, 600])
        rl.addWidget(self.reg_split)
        
        self.sub_tabs.addTab(reg_w, "🗃️ Windows Registry Hive")

        # -- EVTX Sub-Tab --
        evtx_w = QtWidgets.QWidget()
        el = QtWidgets.QVBoxLayout(evtx_w)
        
        etop = QtWidgets.QHBoxLayout()
        self.evtx_src = QtWidgets.QLineEdit(); self.evtx_src.setPlaceholderText("Path to Windows Event Log (.evtx)")
        b_evtx_br = QtWidgets.QPushButton("Browse EVTX")
        b_evtx_br.clicked.connect(self._browse_evtx)
        b_evtx_ld = QtWidgets.QPushButton("⚡ Parse EVTX")
        b_evtx_ld.setStyleSheet("background:#a6e3a1;color:#11111b;font-weight:bold;")
        b_evtx_ld.clicked.connect(self._load_evtx)
        
        etop.addWidget(self.evtx_src); etop.addWidget(b_evtx_br); etop.addWidget(b_evtx_ld)
        el.addLayout(etop)
        
        self.evtx_table = QtWidgets.QTableWidget()
        self.evtx_table.setColumnCount(5)
        self.evtx_table.setHorizontalHeaderLabels(["Event ID", "Time Created", "Provider", "Level", "Data (XML)"])
        self.evtx_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        el.addWidget(self.evtx_table)
        
        self.sub_tabs.addTab(evtx_w, "📑 Windows Event Logs (EVTX)")
        
        self._current_registry = None

    def _browse_reg(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select Registry Hive", "", "All Files (*)")
        if p: self.reg_src.setText(p)

    def _browse_evtx(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select EVTX Log", "", "Event Logs (*.evtx);;All Files (*)")
        if p: self.evtx_src.setText(p)

    def _load_registry(self):
        path = self.reg_src.text().strip()
        if not path: return
        
        try:
            from Registry import Registry
        except ModuleNotFoundError:
            QtWidgets.QMessageBox.critical(self, "Missing Dependency", "python-registry library is not installed.\n\nPlease run:\npip install python-registry")
            return
            
        self.log_signal.emit(f"Loading Registry hive: {path}")
        self.reg_tree.clear()
        self.reg_vals.setRowCount(0)
        QtWidgets.QApplication.processEvents()
        
        try:
            reg = Registry.Registry(path)
            self._current_registry = reg
            root = reg.root()
            root_node = QtWidgets.QTreeWidgetItem([root.name()])
            
            # Store full path or key ref in Data role
            root_node.setData(0, QtCore.Qt.UserRole, root)
            self.reg_tree.addTopLevelItem(root_node)
            
            # Load top level subkeys
            for subkey in root.subkeys():
                child = QtWidgets.QTreeWidgetItem([subkey.name()])
                child.setData(0, QtCore.Qt.UserRole, subkey)
                
                # add dummy node to make it expandable
                if subkey.subkeys_number() > 0:
                    child.addChild(QtWidgets.QTreeWidgetItem(["..."]))
                root_node.addChild(child)
                
            self.reg_tree.itemExpanded.connect(self._on_reg_expand)
            self.log_signal.emit(f"Registry loaded successfully. (Name: {reg.registry_name()})")
            
        except Exception as e:
            self.log_signal.emit(f"Error loading Registry: {str(e)}")
            traceback.print_exc()

    def _on_reg_expand(self, item):
        subkey = item.data(0, QtCore.Qt.UserRole)
        if not subkey: return
        
        # Check if already populated (dummy removed)
        if item.childCount() == 1 and item.child(0).text(0) == "...":
            item.takeChild(0)  # remove dummy
            try:
                for sk in subkey.subkeys():
                    child = QtWidgets.QTreeWidgetItem([sk.name()])
                    child.setData(0, QtCore.Qt.UserRole, sk)
                    if sk.subkeys_number() > 0:
                        child.addChild(QtWidgets.QTreeWidgetItem(["..."]))
                    item.addChild(child)
            except: pass

    def _on_reg_select(self):
        sel = self.reg_tree.selectedItems()
        if not sel: return
        
        key = sel[0].data(0, QtCore.Qt.UserRole)
        self.reg_vals.setRowCount(0)
        if not key: return
        
        try:
            for val in key.values():
                r = self.reg_vals.rowCount(); self.reg_vals.insertRow(r)
                self.reg_vals.setItem(r, 0, QtWidgets.QTableWidgetItem(val.name() or "(Default)"))
                self.reg_vals.setItem(r, 1, QtWidgets.QTableWidgetItem(str(val.value_type_str())))
                
                try:
                    data_str = str(val.value())
                except: data_str = "<binary or decode error>"
                
                self.reg_vals.setItem(r, 2, QtWidgets.QTableWidgetItem(data_str[:200])) # truncate long
        except Exception as e:
            self.log_signal.emit(f"Error reading values: {str(e)}")

    def _load_evtx(self):
        path = self.evtx_src.text().strip()
        if not path: return
        
        try:
            import evtx
        except ModuleNotFoundError:
            QtWidgets.QMessageBox.critical(self, "Missing Dependency", "python-evtx library is not installed.\n\nPlease run:\npip install python-evtx")
            return
            
        self.log_signal.emit(f"Parsing EVTX Log: {path}")
        self.evtx_table.setRowCount(0)
        QtWidgets.QApplication.processEvents()
        
        try:
            with evtx.Evtx(path) as log:
                count = 0
                for record in log.records():
                    xml = record.xml()
                    
                    # Very simple fast XML parse to not freeze GUI
                    import re
                    eid_m = re.search(r'<EventID.*?>(\d+)</EventID>', xml)
                    eid = eid_m.group(1) if eid_m else "N/A"
                    
                    time_m = re.search(r'SystemTime="(.*?)"', xml)
                    time_cre = time_m.group(1) if time_m else "N/A"
                    
                    prov_m = re.search(r'Provider Name="(.*?)"', xml)
                    prov = prov_m.group(1) if prov_m else "N/A"
                    
                    level_m = re.search(r'<Level>(\d+)</Level>', xml)
                    lvl = level_m.group(1) if level_m else "N/A"
                    
                    r = self.evtx_table.rowCount(); self.evtx_table.insertRow(r)
                    self.evtx_table.setItem(r, 0, QtWidgets.QTableWidgetItem(eid))
                    self.evtx_table.setItem(r, 1, QtWidgets.QTableWidgetItem(time_cre))
                    self.evtx_table.setItem(r, 2, QtWidgets.QTableWidgetItem(prov))
                    self.evtx_table.setItem(r, 3, QtWidgets.QTableWidgetItem(lvl))
                    self.evtx_table.setItem(r, 4, QtWidgets.QTableWidgetItem(xml[:100] + "..."))
                    
                    count += 1
                    if count > 500:  # Avoid GUI freeze on massive logs
                        self.log_signal.emit(f"WARNING: Showing only first 500 events.")
                        break
                        
                self.log_signal.emit(f"Parsed {count} EVTX records successfully.")
        except Exception as e:
            self.log_signal.emit(f"Error parsing EVTX: {str(e)}")
            traceback.print_exc()
