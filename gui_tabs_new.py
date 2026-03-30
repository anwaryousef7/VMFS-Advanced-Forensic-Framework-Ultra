"""
New GUI Tabs for VMFS6 Advanced Forensic Framework
====================================================
6 new tabs: VMFS Structure, VMDK Analyzer, Entropy Visualizer,
Deleted Recovery, Network Artifacts, Forensic Dashboard
"""
import os, sys, time, math, struct, hashlib
from PyQt5 import QtCore, QtGui, QtWidgets, QtPrintSupport

from vmfs_parsers import (VMFSVolumeHeader, VMFSFileDescriptor, VMFSResourceAnalyzer,
                          VMFSJournalParser, VMFSDeletedScanner, FD_TYPE_NAMES, SYSTEM_RESOURCE_FILES)
from vmdk_analyzer import (VMDKDescriptorParser, VMDKSparseHeader, VMDKGrainAnalyzer,
                           VMDKSnapshotChain, VMDKIntegrityCheck, get_sample_descriptor,
                           CREATE_TYPE_DESCRIPTIONS, ADAPTER_TYPES)
from forensic_engine import (DeepSignatureScanner, EntropyAnalyzer, NetworkArtifactExtractor,
                              ESXiConfigParser, HashDatabase, EvidenceReportGenerator,
                              ForensicStats)

def _fmt(n):
    for u in ("B","KB","MB","GB","TB"):
        if n < 1024: return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"

# ═══════════════════════════════════════════════════════════════
#  Tab 8: VMFS Structure Viewer
# ═══════════════════════════════════════════════════════════════
class VMFSStructureTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)
        # Source selector
        top = QtWidgets.QHBoxLayout()
        self.src_edit = QtWidgets.QLineEdit()
        self.src_edit.setPlaceholderText("Path to raw VMFS device, image, or mounted .sf directory")
        b_browse = QtWidgets.QPushButton("Browse"); b_browse.clicked.connect(self._browse_src)
        b_parse = QtWidgets.QPushButton("🔬 Parse Volume Header")
        b_parse.setStyleSheet("background:#89b4fa;color:#11111b;font-weight:bold;padding:8px;border-radius:6px;")
        b_parse.clicked.connect(self._parse_header)
        top.addWidget(QtWidgets.QLabel("Source:")); top.addWidget(self.src_edit)
        top.addWidget(b_browse); top.addWidget(b_parse)
        lay.addLayout(top)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Horizontal)

        # Left: Superblock tree
        left_w = QtWidgets.QWidget(); ll = QtWidgets.QVBoxLayout(left_w); ll.setContentsMargins(0,0,0,0)
        ll.addWidget(QtWidgets.QLabel("📋 Volume Header (Superblock)"))
        self.header_tree = QtWidgets.QTreeWidget()
        self.header_tree.setHeaderLabels(["Field", "Value", "Hex"])
        self.header_tree.setColumnWidth(0, 200); self.header_tree.setColumnWidth(1, 250)
        ll.addWidget(self.header_tree)

        # Resource files
        b_scan_sf = QtWidgets.QPushButton("📂 Scan Resource Files (.sf)")
        b_scan_sf.setStyleSheet("background:#a6e3a1;color:#11111b;font-weight:bold;padding:6px;")
        b_scan_sf.clicked.connect(self._scan_resources)
        ll.addWidget(b_scan_sf)
        self.sf_table = QtWidgets.QTableWidget()
        self.sf_table.setColumnCount(7)
        self.sf_table.setHorizontalHeaderLabels(["File","Type","Size","Entries","Utilization","Entropy","MD5"])
        self.sf_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        self.sf_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        ll.addWidget(self.sf_table)
        splitter.addWidget(left_w)

        # Right: File Descriptors + Journal
        right_w = QtWidgets.QWidget(); rl = QtWidgets.QVBoxLayout(right_w); rl.setContentsMargins(0,0,0,0)
        tabs = QtWidgets.QTabWidget()

        # FD tab
        fd_w = QtWidgets.QWidget(); fl = QtWidgets.QVBoxLayout(fd_w)
        fd_top = QtWidgets.QHBoxLayout()
        self.fd_src = QtWidgets.QLineEdit(); self.fd_src.setPlaceholderText("FDC file (.fdc.sf) or raw image")
        b_fd_scan = QtWidgets.QPushButton("Scan Descriptors"); b_fd_scan.clicked.connect(self._scan_fds)
        fd_top.addWidget(self.fd_src); fd_top.addWidget(b_fd_scan)
        fl.addLayout(fd_top)
        self.fd_table = QtWidgets.QTableWidget()
        self.fd_table.setColumnCount(8)
        self.fd_table.setHorizontalHeaderLabels(["#","Type","Size","Modified","Accessed","Created","Blocks","Name Hint"])
        self.fd_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        self.fd_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.fd_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        fl.addWidget(self.fd_table)
        
        b_extract_nat = QtWidgets.QPushButton("💾 Native Block Extraction (Bypass OS)")
        b_extract_nat.setStyleSheet("background:#a6e3a1;color:#11111b;font-weight:bold;padding:6px;")
        b_extract_nat.clicked.connect(self._extract_native)
        
        b_timeline = QtWidgets.QPushButton("⏱️ Export MACB Super Timeline")
        b_timeline.setStyleSheet("background:#cba6f7;color:#11111b;font-weight:bold;padding:6px;")
        b_timeline.clicked.connect(self._export_timeline)
        
        btn_lay = QtWidgets.QHBoxLayout()
        btn_lay.addWidget(b_extract_nat)
        btn_lay.addWidget(b_timeline)
        fl.addLayout(btn_lay)
        tabs.addTab(fd_w, "File Descriptors")

        # Journal tab
        jnl_w = QtWidgets.QWidget(); jl = QtWidgets.QVBoxLayout(jnl_w)
        jnl_top = QtWidgets.QHBoxLayout()
        self.jnl_src = QtWidgets.QLineEdit(); self.jnl_src.setPlaceholderText("Journal file (.jbc.sf)")
        b_jnl = QtWidgets.QPushButton("Parse Journal"); b_jnl.clicked.connect(self._parse_journal)
        jnl_top.addWidget(self.jnl_src); jnl_top.addWidget(b_jnl)
        jl.addLayout(jnl_top)
        self.jnl_table = QtWidgets.QTableWidget()
        self.jnl_table.setColumnCount(6)
        self.jnl_table.setHorizontalHeaderLabels(["TxID","Timestamp","Operation","Block","Length","Status"])
        self.jnl_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        jl.addWidget(self.jnl_table)
        tabs.addTab(jnl_w, "Journal Transactions")

        rl.addWidget(tabs)
        splitter.addWidget(right_w)
        splitter.setSizes([500, 600])
        lay.addWidget(splitter)

    def _browse_src(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select source", "", "All (*)")
        if p: self.src_edit.setText(p)

    def _parse_header(self):
        src = self.src_edit.text().strip()
        if not src or not os.path.exists(src): return
        self.header_tree.clear()
        info = VMFSVolumeHeader.parse_file(src)
        fields = [
            ("Magic", f"0x{info.magic:08X}", hex(info.magic)),
            ("Version", str(info.version), ""),
            ("Label", info.label, ""),
            ("UUID", info.uuid, info.uuid_bytes.hex() if info.uuid_bytes else ""),
            ("Block Size", _fmt(info.block_size), hex(info.block_size)),
            ("Sub-block Size", _fmt(info.subblock_size), hex(info.subblock_size)),
            ("Num Blocks", f"{info.num_blocks:,}", hex(info.num_blocks)),
            ("Capacity", _fmt(info.capacity_bytes), ""),
            ("Created", info.creation_time_str or "N/A", ""),
            ("Modified", info.modification_time_str or "N/A", ""),
            ("Feature Flags", f"0x{info.feature_flags:08X}", ""),
            ("Journal Size", f"{info.journal_size:,}", ""),
            ("LVM UUID", info.lvm_uuid, ""),
            ("Valid", "✅ Yes" if info.is_valid else "❌ No", ""),
        ]
        for name, val, hx in fields:
            item = QtWidgets.QTreeWidgetItem([name, val, hx])
            if "Valid" in name: item.setForeground(1, QtGui.QColor("#a6e3a1" if info.is_valid else "#f38ba8"))
            self.header_tree.addTopLevelItem(item)
        if info.parse_errors:
            err_item = QtWidgets.QTreeWidgetItem(["Parse Errors", "; ".join(info.parse_errors), ""])
            err_item.setForeground(0, QtGui.QColor("#f38ba8"))
            self.header_tree.addTopLevelItem(err_item)
        # Raw header bytes
        if info.raw_header:
            raw_item = QtWidgets.QTreeWidgetItem(["Raw Header (first 64)", "", ""])
            raw_item.addChild(QtWidgets.QTreeWidgetItem(["Hex", " ".join(f"{b:02X}" for b in info.raw_header[:64]), ""]))
            self.header_tree.addTopLevelItem(raw_item)
        self.log_signal.emit(f"Parsed VMFS header from {src} — Valid: {info.is_valid}")

    def _scan_resources(self):
        src = self.src_edit.text().strip()
        if not src: return
        scan_dir = src if os.path.isdir(src) else os.path.dirname(src)
        results = VMFSResourceAnalyzer.scan_directory(scan_dir)
        self.sf_table.setRowCount(0)
        for r in results:
            row = self.sf_table.rowCount(); self.sf_table.insertRow(row)
            vals = [r.filename, r.sf_type, _fmt(r.file_size), str(r.entry_count),
                    f"{r.utilization_pct:.1f}%", f"{r.entropy:.2f}", r.md5[:16]+"..."]
            for c, v in enumerate(vals):
                self.sf_table.setItem(row, c, QtWidgets.QTableWidgetItem(v))
        self.log_signal.emit(f"Found {len(results)} resource files")

    def _scan_fds(self):
        src = self.fd_src.text().strip()
        if not src or not os.path.exists(src): return
        fds = VMFSFileDescriptor.scan_descriptors(src, count=500)
        self.fd_table.setRowCount(0)
        for fd in fds:
            row = self.fd_table.rowCount(); self.fd_table.insertRow(row)
            vals = [str(fd.fd_index), fd.fd_type_name, _fmt(fd.file_size),
                    fd.mtime_str or "—", fd.atime_str or "—", fd.ctime_str or "—",
                    str(len(fd.block_list)), fd.name_hint]
            for c, v in enumerate(vals):
                item = QtWidgets.QTableWidgetItem(v)
                if fd.is_deleted: item.setForeground(QtGui.QColor("#f38ba8"))
                self.fd_table.setItem(row, c, item)

    def _parse_journal(self):
        src = self.jnl_src.text().strip()
        if not src or not os.path.exists(src): return
        entries = VMFSJournalParser.parse_journal(src)
        self.jnl_table.setRowCount(0)
        for e in entries[:1000]:
            row = self.jnl_table.rowCount(); self.jnl_table.insertRow(row)
            vals = [str(e.transaction_id), e.timestamp_str or "—", e.operation_name,
                    str(e.target_block), str(e.data_length), e.status]
            for c, v in enumerate(vals):
                self.jnl_table.setItem(row, c, QtWidgets.QTableWidgetItem(v))

    def _extract_native(self):
        rows = self.fd_table.selectionModel().selectedRows()
        if not rows:
            QtWidgets.QMessageBox.warning(self, "No Selection", "Please select a file descriptor row to extract.")
            return
            
        src = self.src_edit.text().strip()
        if not src or not os.path.exists(src):
            QtWidgets.QMessageBox.warning(self, "No Source", "Please browse and select the RAW VMFS Device/Image in the main Source field at the top.")
            return
            
        row = rows[0].row()
        fd_index = int(self.fd_table.item(row, 0).text())
        name_hint = self.fd_table.item(row, 7).text() or f"file_{fd_index}.bin"
        
        out_path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save Native Extracted File", name_hint, "All Files (*)")
        if not out_path: return
        
        from vmfs_native_extractor import VMFSNativeExtractor
        from vmfs_parsers import VMFSFileDescriptor
        
        self.log_signal.emit(f"Starting native block extraction for FD {fd_index}...")
        QtWidgets.QApplication.processEvents()
        
        fdc_src = self.fd_src.text().strip()
        fds = VMFSFileDescriptor.scan_descriptors(fdc_src, count=fd_index+100)
        target_fd = None
        for fd in fds:
            if fd.fd_index == fd_index:
                target_fd = fd; break
                
        if not target_fd:
            self.log_signal.emit(f"❌ Failed to locate File Descriptor {fd_index} again for extraction. Ensure it was parsed.")
            return
            
        extractor = VMFSNativeExtractor(src)
        success = extractor.get_file_content_by_fd(target_fd, out_path)
        if success:
            self.log_signal.emit(f"✅ Native extraction successful: {out_path}")
        else:
            self.log_signal.emit(f"❌ Native extraction failed.")

    def _export_timeline(self):
        if self.fd_table.rowCount() == 0:
            QtWidgets.QMessageBox.warning(self, "No Data", "Please scan file descriptors first.")
            return
            
        out_path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Export Super Timeline", "macb_timeline.csv", "CSV (*.csv)")
        if not out_path: return
        
        self.log_signal.emit("Generating MACB Super Timeline...")
        QtWidgets.QApplication.processEvents()
        
        import csv
        try:
            with open(out_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(["Date", "Time", "MACB", "Source", "Type", "Description", "Size"])
                
                rows_written = 0
                for r in range(self.fd_table.rowCount()):
                    fd_idx = self.fd_table.item(r, 0).text()
                    fd_type = self.fd_table.item(r, 1).text()
                    size = self.fd_table.item(r, 2).text()
                    mtime = self.fd_table.item(r, 3).text()
                    atime = self.fd_table.item(r, 4).text()
                    ctime = self.fd_table.item(r, 5).text()
                    name = self.fd_table.item(r, 7).text()
                    desc = f"File {name} (Inode {fd_idx})"
                    
                    def emit_row(ts, str_macb):
                        if not ts or ts == "—" or "1970" in ts: return
                        parts = ts.split(" ", 1)
                        if len(parts) == 2:
                            writer.writerow([parts[0], parts[1], str_macb, "VMFS6 .fdc.sf", fd_type, desc, size])
                            
                    emit_row(mtime, "M...")
                    emit_row(atime, ".A..")
                    emit_row(ctime, "..C.")
                    rows_written += 3
                    
            self.log_signal.emit(f"✅ Super Timeline exported to {out_path} ({rows_written} entries).")
        except Exception as e:
            self.log_signal.emit(f"❌ Timeline export failed: {e}")


# ═══════════════════════════════════════════════════════════════
#  Tab 9: VMDK Deep Analyzer
# ═══════════════════════════════════════════════════════════════
class VMDKAnalyzerTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)
        top = QtWidgets.QHBoxLayout()
        self.vmdk_edit = QtWidgets.QLineEdit(); self.vmdk_edit.setPlaceholderText("Path to .vmdk descriptor file")
        b_browse = QtWidgets.QPushButton("Browse"); b_browse.clicked.connect(self._browse)
        b_parse = QtWidgets.QPushButton("🔍 Analyze VMDK")
        b_parse.setStyleSheet("background:#89b4fa;color:#11111b;font-weight:bold;padding:8px;border-radius:6px;")
        b_parse.clicked.connect(self._analyze)
        b_sample = QtWidgets.QPushButton("📄 Load Sample")
        b_sample.setStyleSheet("background:#fab387;color:#11111b;font-weight:bold;padding:8px;")
        b_sample.clicked.connect(self._load_sample)
        top.addWidget(self.vmdk_edit); top.addWidget(b_browse); top.addWidget(b_parse); top.addWidget(b_sample)
        lay.addLayout(top)

        tabs = QtWidgets.QTabWidget()

        # Descriptor tree
        self.desc_tree = QtWidgets.QTreeWidget()
        self.desc_tree.setHeaderLabels(["Property", "Value"])
        self.desc_tree.setColumnWidth(0, 250)
        tabs.addTab(self.desc_tree, "📋 Descriptor")

        # Sparse header
        self.sparse_tree = QtWidgets.QTreeWidget()
        self.sparse_tree.setHeaderLabels(["Field", "Value", "Details"])
        self.sparse_tree.setColumnWidth(0, 200)
        tabs.addTab(self.sparse_tree, "🔧 Sparse Header")

        # Grain heatmap
        self.grain_widget = GrainHeatmapWidget()
        grain_w = QtWidgets.QWidget(); gl = QtWidgets.QVBoxLayout(grain_w)
        b_grain = QtWidgets.QPushButton("📊 Analyze Grain Allocation")
        b_grain.setStyleSheet("background:#a6e3a1;color:#11111b;font-weight:bold;padding:8px;")
        b_grain.clicked.connect(self._analyze_grains)
        self.grain_stats_lbl = QtWidgets.QLabel("Click 'Analyze' to scan grain tables")
        self.grain_stats_lbl.setStyleSheet("color:#cba6f7;padding:8px;font-size:13px;")
        gl.addWidget(b_grain); gl.addWidget(self.grain_stats_lbl); gl.addWidget(self.grain_widget)
        tabs.addTab(grain_w, "🗺️ Grain Map")

        # Snapshot chain
        self.chain_tree = QtWidgets.QTreeWidget()
        self.chain_tree.setHeaderLabels(["VMDK File", "CID", "Type", "Path"])
        self.chain_tree.setColumnWidth(0, 300)
        chain_w = QtWidgets.QWidget(); cl = QtWidgets.QVBoxLayout(chain_w)
        b_chain = QtWidgets.QPushButton("🔗 Build Snapshot Chain")
        b_chain.setStyleSheet("background:#cba6f7;color:#11111b;font-weight:bold;padding:8px;")
        b_chain.clicked.connect(self._build_chain)
        cl.addWidget(b_chain); cl.addWidget(self.chain_tree)
        tabs.addTab(chain_w, "🔗 Snapshot Chain")

        # Integrity check
        self.integrity_table = QtWidgets.QTableWidget()
        self.integrity_table.setColumnCount(3)
        self.integrity_table.setHorizontalHeaderLabels(["Check", "Status", "Detail"])
        self.integrity_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        integ_w = QtWidgets.QWidget(); il = QtWidgets.QVBoxLayout(integ_w)
        b_integ = QtWidgets.QPushButton("✅ Run Integrity Check")
        b_integ.setStyleSheet("background:#f38ba8;color:#11111b;font-weight:bold;padding:8px;")
        b_integ.clicked.connect(self._check_integrity)
        self.integ_lbl = QtWidgets.QLabel("")
        il.addWidget(b_integ); il.addWidget(self.integ_lbl); il.addWidget(self.integrity_table)
        tabs.addTab(integ_w, "✅ Integrity")

        lay.addWidget(tabs)

    def _browse(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select VMDK", "", "VMDK (*.vmdk);;All (*)")
        if p: self.vmdk_edit.setText(p)

    def _load_sample(self):
        self.desc_tree.clear()
        desc = VMDKDescriptorParser.parse_text(get_sample_descriptor())
        self._populate_desc_tree(desc)
        self.log_signal.emit("Loaded sample VMDK descriptor")

    def _analyze(self):
        path = self.vmdk_edit.text().strip()
        if not path or not os.path.exists(path): return
        self.desc_tree.clear(); self.sparse_tree.clear()
        desc = VMDKDescriptorParser.parse_file(path)
        self._populate_desc_tree(desc)
        # Try sparse header
        hdr = VMDKSparseHeader.parse_file(path)
        if not hdr.is_valid:
            for ext in desc.extents:
                ext_path = os.path.join(os.path.dirname(path), ext.filename)
                if os.path.exists(ext_path):
                    hdr = VMDKSparseHeader.parse_file(ext_path)
                    if hdr.is_valid: break
        if hdr.is_valid: self._populate_sparse_tree(hdr)
        self.log_signal.emit(f"Analyzed VMDK: {path}")

    def _populate_desc_tree(self, desc):
        def add(parent, name, val):
            return QtWidgets.QTreeWidgetItem(parent, [name, str(val)])
        root = self.desc_tree
        add(root, "Version", desc.version)
        add(root, "CID", desc.cid)
        add(root, "Parent CID", desc.parent_cid)
        add(root, "Create Type", f"{desc.create_type} — {desc.create_type_desc}")
        add(root, "Is Snapshot", "Yes ⚠️" if desc.is_snapshot else "No")
        add(root, "Is Thin", "Yes" if desc.is_thin else "No")
        add(root, "Total Size", _fmt(desc.total_size_bytes))
        add(root, "Adapter", f"{desc.adapter_type} ({desc.adapter_desc})")
        add(root, "HW Version", desc.virtual_hw_version)
        add(root, "UUID", desc.uuid)
        if desc.geometry_cylinders:
            add(root, "Geometry", f"C={desc.geometry_cylinders} H={desc.geometry_heads} S={desc.geometry_sectors}")
        # Extents
        ext_node = QtWidgets.QTreeWidgetItem(root, ["Extents", f"{len(desc.extents)} extent(s)"])
        root.addTopLevelItem(ext_node)
        for i, e in enumerate(desc.extents):
            en = QtWidgets.QTreeWidgetItem(ext_node, [f"Extent {i}", f"{e.access} {e.extent_type} {e.size_human()} → {e.filename}"])
        ext_node.setExpanded(True)
        # DDB
        if desc.ddb:
            ddb_node = QtWidgets.QTreeWidgetItem(root, ["Disk Database", f"{len(desc.ddb)} entries"])
            root.addTopLevelItem(ddb_node)
            for k, v in sorted(desc.ddb.items()):
                QtWidgets.QTreeWidgetItem(ddb_node, [k, v])

    def _populate_sparse_tree(self, hdr):
        root = self.sparse_tree
        items = [
            ("Magic", hdr.magic_str, f"0x{hdr.magic:08X}"),
            ("Version", str(hdr.version), ""),
            ("Flags", f"0x{hdr.flags:08X}", " | ".join(hdr.get_flags_description())),
            ("Capacity", _fmt(hdr.capacity_bytes), f"{hdr.capacity_sectors:,} sectors"),
            ("Grain Size", _fmt(hdr.grain_size_bytes), f"{hdr.grain_size_sectors} sectors"),
            ("GD Offset", f"Sector {hdr.gd_offset:,}", f"Byte 0x{hdr.gd_offset*512:X}"),
            ("RGD Offset", f"Sector {hdr.rgd_offset:,}", "Redundant GD"),
            ("Descriptor", f"Offset: {hdr.descriptor_offset}, Size: {hdr.descriptor_size}", "sectors"),
            ("GTEs per GT", str(hdr.num_gtes_per_gt), ""),
            ("Overhead", _fmt(hdr.overhead_bytes), f"{hdr.overhead_sectors:,} sectors"),
            ("Compression", hdr.compress_name, ""),
            ("Unclean Shutdown", "⚠️ YES" if hdr.unclean_shutdown else "No", ""),
            ("Total Grains", f"{hdr.total_grains:,}", ""),
            ("Total GTs", f"{hdr.total_grain_tables:,}", ""),
        ]
        for name, val, detail in items:
            item = QtWidgets.QTreeWidgetItem([name, val, detail])
            if "Unclean" in name and hdr.unclean_shutdown:
                item.setForeground(1, QtGui.QColor("#f38ba8"))
            root.addTopLevelItem(item)

    def _analyze_grains(self):
        path = self.vmdk_edit.text().strip()
        if not path: return
        desc = VMDKDescriptorParser.parse_file(path)
        target = path
        for ext in desc.extents:
            if ext.extent_type in ("SPARSE", "VMFSSPARSE"):
                ep = os.path.join(os.path.dirname(path), ext.filename)
                if os.path.exists(ep): target = ep; break
        hdr = VMDKSparseHeader.parse_file(target)
        if not hdr.is_valid:
            self.grain_stats_lbl.setText("❌ No valid sparse header found")
            return
        stats = VMDKGrainAnalyzer.analyze(target, hdr)
        self.grain_stats_lbl.setText(
            f"Total: {stats.total_grains:,} grains | Allocated: {stats.allocated_grains:,} ({stats.allocation_pct:.1f}%) | "
            f"Sparse: {stats.sparse_grains:,} | Fragmentation: {stats.fragmentation_score:.1f}% | "
            f"Data: {_fmt(stats.actual_data_bytes)}")
        self.grain_widget.set_data(stats.grain_map)

    def _build_chain(self):
        path = self.vmdk_edit.text().strip()
        if not path: return
        directory = os.path.dirname(path) or "."
        roots, warnings = VMDKSnapshotChain.build_chain(directory)
        self.chain_tree.clear()
        flat = VMDKSnapshotChain.chain_to_list(roots)
        items_by_depth = {}
        for depth, node in flat:
            icon = "🗄️" if node.is_base else ("⚠️" if node.is_orphan else "📸")
            type_str = "Base Disk" if node.is_base else ("Orphan!" if node.is_orphan else "Snapshot")
            tree_item = QtWidgets.QTreeWidgetItem([f"{icon} {node.filename}", node.cid, type_str, node.filepath])
            if node.is_orphan: tree_item.setForeground(2, QtGui.QColor("#f38ba8"))
            if depth == 0:
                self.chain_tree.addTopLevelItem(tree_item)
            elif depth - 1 in items_by_depth:
                items_by_depth[depth - 1].addChild(tree_item)
            items_by_depth[depth] = tree_item
        self.chain_tree.expandAll()
        for w in warnings: self.log_signal.emit(f"⚠️ {w}")

    def _check_integrity(self):
        path = self.vmdk_edit.text().strip()
        if not path or not os.path.exists(path): return
        result = VMDKIntegrityCheck.check(path)
        self.integrity_table.setRowCount(0)
        for name, passed, detail in result.details:
            row = self.integrity_table.rowCount(); self.integrity_table.insertRow(row)
            status = "✅ PASS" if passed else "❌ FAIL"
            self.integrity_table.setItem(row, 0, QtWidgets.QTableWidgetItem(name))
            s_item = QtWidgets.QTableWidgetItem(status)
            s_item.setForeground(QtGui.QColor("#a6e3a1" if passed else "#f38ba8"))
            self.integrity_table.setItem(row, 1, s_item)
            self.integrity_table.setItem(row, 2, QtWidgets.QTableWidgetItem(detail))
        self.integ_lbl.setText(f"{'✅ ALL CHECKS PASSED' if result.is_valid else '❌ ISSUES FOUND'} — {result.checks_passed} passed, {result.checks_failed} failed")
        self.integ_lbl.setStyleSheet(f"color:{'#a6e3a1' if result.is_valid else '#f38ba8'};font-weight:bold;font-size:14px;padding:8px;")


class GrainHeatmapWidget(QtWidgets.QWidget):
    """Visual grain allocation heatmap"""
    def __init__(self):
        super().__init__()
        self._data = []
        self.setMinimumHeight(120)

    def set_data(self, grain_map):
        self._data = grain_map
        self.update()

    def paintEvent(self, event):
        if not self._data: return
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.Antialiasing)
        w, h = self.width(), self.height()
        n = len(self._data)
        cols = max(1, int(math.sqrt(n * w / h)))
        rows = max(1, (n + cols - 1) // cols)
        cw = max(1, w // cols)
        ch = max(1, h // rows)
        for i, val in enumerate(self._data):
            x = (i % cols) * cw
            y = (i // cols) * ch
            color = QtGui.QColor("#a6e3a1") if val else QtGui.QColor("#1e1e2e")
            painter.fillRect(x, y, cw-1, ch-1, color)
        painter.end()


# ═══════════════════════════════════════════════════════════════
#  Tab 10: Entropy Visualizer
# ═══════════════════════════════════════════════════════════════
class EntropyVisualizerTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)
        top = QtWidgets.QHBoxLayout()
        self.ent_src = QtWidgets.QLineEdit(); self.ent_src.setPlaceholderText("File to analyze")
        b_browse = QtWidgets.QPushButton("Browse"); b_browse.clicked.connect(self._browse)
        self.block_cb = QtWidgets.QComboBox()
        self.block_cb.addItems(["256 B", "1 KB", "4 KB", "16 KB", "64 KB"])
        self.block_cb.setCurrentIndex(2)
        b_analyze = QtWidgets.QPushButton("🌡️ Analyze Entropy")
        b_analyze.setStyleSheet("background:#f38ba8;color:#11111b;font-weight:bold;padding:8px;border-radius:6px;")
        b_analyze.clicked.connect(self._analyze)
        b_test = QtWidgets.QPushButton("🧪 Test Data")
        b_test.setStyleSheet("background:#fab387;color:#11111b;font-weight:bold;padding:6px;")
        b_test.clicked.connect(self._generate_test)
        top.addWidget(self.ent_src); top.addWidget(b_browse)
        top.addWidget(QtWidgets.QLabel("Block:")); top.addWidget(self.block_cb)
        top.addWidget(b_analyze); top.addWidget(b_test)
        lay.addLayout(top)

        self.summary_lbl = QtWidgets.QLabel("Select a file and click Analyze")
        self.summary_lbl.setStyleSheet("color:#cba6f7;font-size:14px;font-weight:bold;padding:6px;")
        lay.addWidget(self.summary_lbl)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Vertical)
        self.heatmap = EntropyHeatmapWidget()
        splitter.addWidget(self.heatmap)

        bottom_w = QtWidgets.QWidget(); bl = QtWidgets.QHBoxLayout(bottom_w)
        self.histogram_widget = HistogramWidget()
        self.regions_edit = QtWidgets.QPlainTextEdit()
        self.regions_edit.setReadOnly(True)
        self.regions_edit.setStyleSheet("background:#11111b;color:#a6e3a1;font-family:Courier New;")
        self.regions_edit.setMaximumHeight(200)
        bl.addWidget(self.histogram_widget, 1)
        bl.addWidget(self.regions_edit, 1)
        splitter.addWidget(bottom_w)
        splitter.setSizes([300, 200])
        lay.addWidget(splitter)

        self._result = None

    def _browse(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select file", "", "All (*)")
        if p: self.ent_src.setText(p)

    def _get_block_size(self):
        sizes = [256, 1024, 4096, 16384, 65536]
        return sizes[self.block_cb.currentIndex()]

    def _analyze(self):
        path = self.ent_src.text().strip()
        if not path or not os.path.exists(path): return
        bs = self._get_block_size()
        self._result = EntropyAnalyzer.analyze_file(path, bs)
        self._display_result()

    def _generate_test(self):
        import random
        # Generate synthetic test data: zeros + text + random
        data = b'\x00' * 4096  # zero region
        data += b"Hello World! This is a test of the entropy analyzer. " * 80  # text
        data += bytes(random.getrandbits(8) for _ in range(4096))  # random/encrypted
        data += b'\x00' * 2048
        data += b"VMFS6 forensic analysis test data pattern " * 50
        tmp_path = os.path.join(os.environ.get('TEMP', '/tmp'), 'entropy_test.bin')
        with open(tmp_path, 'wb') as f: f.write(data)
        self.ent_src.setText(tmp_path)
        self._result = EntropyAnalyzer.analyze_bytes(data, self._get_block_size())
        self._display_result()

    def _display_result(self):
        r = self._result
        if not r: return
        self.summary_lbl.setText(
            f"Overall Entropy: {r.overall_entropy:.4f} ({r.classification.upper()}) | "
            f"File: {_fmt(r.file_size)} | Blocks: {len(r.blocks)} | "
            f"🔴 Encrypted: {len(r.encrypted_regions)} | 🟡 Compressed: {len(r.compressed_regions)} | "
            f"🟢 Text: {len(r.text_regions)} | ⚫ Zero: {len(r.zero_regions)}")
        self.heatmap.set_data(r.blocks)
        self.histogram_widget.set_data(r.histogram)
        lines = ["═══ Region Analysis ═══\n"]
        for start, end in r.encrypted_regions:
            lines.append(f"🔴 ENCRYPTED  0x{start:08X} - 0x{end:08X}  ({_fmt(end-start)})")
        for start, end in r.compressed_regions:
            lines.append(f"🟡 COMPRESSED 0x{start:08X} - 0x{end:08X}  ({_fmt(end-start)})")
        for start, end in r.zero_regions:
            lines.append(f"⚫ ZERO       0x{start:08X} - 0x{end:08X}  ({_fmt(end-start)})")
        for start, end in r.text_regions[:20]:
            lines.append(f"🟢 TEXT       0x{start:08X} - 0x{end:08X}  ({_fmt(end-start)})")
        self.regions_edit.setPlainText("\n".join(lines))


class EntropyHeatmapWidget(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self._blocks = []
        self.setMinimumHeight(80)

    def set_data(self, blocks):
        self._blocks = blocks
        self.update()

    def paintEvent(self, event):
        if not self._blocks: return
        painter = QtGui.QPainter(self)
        w, h = self.width(), self.height()
        n = len(self._blocks)
        bar_w = max(1, w / n)
        for i, block in enumerate(self._blocks):
            e = block.entropy
            # Green(0) → Yellow(4) → Red(8)
            if e < 4: r, g, b_val = int(e*64), 200, 50
            elif e < 6: r, g, b_val = 200, int(200 - (e-4)*80), 50
            else: r, g, b_val = 220, int(max(0, 100-(e-6)*50)), 50
            painter.fillRect(int(i*bar_w), 0, max(1, int(bar_w)), h, QtGui.QColor(r, g, b_val))
        # Labels
        painter.setPen(QtGui.QColor(255,255,255,180))
        painter.setFont(QtGui.QFont("Segoe UI", 8))
        painter.drawText(5, 15, "Low Entropy")
        painter.drawText(w-80, 15, "High Entropy")
        painter.end()


class HistogramWidget(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self._data = []
        self.setMinimumHeight(100)

    def set_data(self, histogram):
        self._data = histogram if histogram else []
        self.update()

    def paintEvent(self, event):
        if not self._data or len(self._data) != 256: return
        painter = QtGui.QPainter(self)
        w, h = self.width(), self.height() - 20
        mx = max(self._data) if max(self._data) > 0 else 1
        bar_w = max(1, w / 256)
        for i, val in enumerate(self._data):
            bh = int((val / mx) * h)
            painter.fillRect(int(i*bar_w), h-bh+10, max(1, int(bar_w)), bh, QtGui.QColor(137, 180, 250))
        painter.setPen(QtGui.QColor(200,200,200))
        painter.setFont(QtGui.QFont("Segoe UI", 8))
        painter.drawText(5, h+18, "Byte Value Distribution (0x00 → 0xFF)")
        painter.end()


# ═══════════════════════════════════════════════════════════════
#  Tab 11: Deleted File Recovery
# ═══════════════════════════════════════════════════════════════
class DeletedRecoveryTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)
        top = QtWidgets.QHBoxLayout()
        self.del_src = QtWidgets.QLineEdit(); self.del_src.setPlaceholderText("Raw image / .fdc.sf / device")
        b_browse = QtWidgets.QPushButton("Browse"); b_browse.clicked.connect(self._browse)
        b_scan = QtWidgets.QPushButton("🗑️ Scan Deleted Files")
        b_scan.setStyleSheet("background:#f38ba8;color:#11111b;font-weight:bold;padding:8px;border-radius:6px;")
        b_scan.clicked.connect(self._scan)
        top.addWidget(self.del_src); top.addWidget(b_browse); top.addWidget(b_scan)
        lay.addLayout(top)
        self.status_lbl = QtWidgets.QLabel("Configure source and click Scan")
        self.status_lbl.setStyleSheet("color:#cba6f7;font-size:13px;padding:4px;")
        lay.addWidget(self.status_lbl)
        self.del_table = QtWidgets.QTableWidget()
        self.del_table.setColumnCount(8)
        self.del_table.setHorizontalHeaderLabels(["#","Former Type","Size","Modified","Accessed","Created","Blocks","Name Hint"])
        self.del_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        self.del_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.del_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        lay.addWidget(self.del_table)
        b_export = QtWidgets.QPushButton("💾 Export Selected Metadata")
        b_export.clicked.connect(self._export)
        lay.addWidget(b_export)

    def _browse(self):
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select source", "", "All (*)")
        if p: self.del_src.setText(p)

    def _scan(self):
        src = self.del_src.text().strip()
        if not src or not os.path.exists(src): return
        self.status_lbl.setText("Scanning... this may take a moment")
        QtWidgets.QApplication.processEvents()
        deleted = VMFSDeletedScanner.scan(src)
        self.del_table.setRowCount(0)
        for fd in deleted:
            row = self.del_table.rowCount(); self.del_table.insertRow(row)
            vals = [str(fd.fd_index), fd.fd_type_name, _fmt(fd.file_size),
                    fd.mtime_str or "—", fd.atime_str or "—", fd.ctime_str or "—",
                    str(len(fd.block_list)), fd.name_hint]
            for c, v in enumerate(vals):
                item = QtWidgets.QTableWidgetItem(v)
                item.setForeground(QtGui.QColor("#f38ba8"))
                self.del_table.setItem(row, c, item)
        self.status_lbl.setText(f"Found {len(deleted)} deleted file descriptors")

    def _export(self):
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save", "deleted_files.csv", "CSV (*.csv)")
        if not path: return
        with open(path, 'w', newline='', encoding='utf-8') as f:
            w = csv.writer(f)
            w.writerow(["Index","Type","Size","Modified","Accessed","Created","Blocks","Name"])
            for r in range(self.del_table.rowCount()):
                w.writerow([self.del_table.item(r,c).text() for c in range(8)])
        self.log_signal.emit(f"Exported to {path}")

import csv  # ensure import

# ═══════════════════════════════════════════════════════════════
#  Tab 12: Network Artifacts
# ═══════════════════════════════════════════════════════════════
class NetworkArtifactsTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)
        top = QtWidgets.QHBoxLayout()
        self.net_src = QtWidgets.QLineEdit(); self.net_src.setPlaceholderText("File or directory to scan")
        b_browse = QtWidgets.QPushButton("Browse"); b_browse.clicked.connect(self._browse)
        b_scan = QtWidgets.QPushButton("🌐 Extract Network Artifacts")
        b_scan.setStyleSheet("background:#89b4fa;color:#11111b;font-weight:bold;padding:8px;border-radius:6px;")
        b_scan.clicked.connect(self._scan)
        self.inc_private = QtWidgets.QCheckBox("Include private IPs"); self.inc_private.setChecked(True)
        top.addWidget(self.net_src); top.addWidget(b_browse); top.addWidget(self.inc_private); top.addWidget(b_scan)
        lay.addLayout(top)
        # Filter
        filt = QtWidgets.QHBoxLayout()
        self.filter_cb = QtWidgets.QComboBox()
        self.filter_cb.addItems(["All", "IPv4", "IPv6", "MAC", "URL", "Email"])
        self.filter_cb.currentTextChanged.connect(self._apply_filter)
        self.search_edit = QtWidgets.QLineEdit(); self.search_edit.setPlaceholderText("Search...")
        self.search_edit.textChanged.connect(self._apply_filter)
        self.count_lbl = QtWidgets.QLabel("0 artifacts")
        filt.addWidget(QtWidgets.QLabel("Filter:")); filt.addWidget(self.filter_cb)
        filt.addWidget(self.search_edit); filt.addWidget(self.count_lbl)
        lay.addLayout(filt)
        self.net_table = QtWidgets.QTableWidget()
        self.net_table.setColumnCount(5)
        self.net_table.setHorizontalHeaderLabels(["Type","Value","Source File","Offset","Context"])
        self.net_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        self.net_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        lay.addWidget(self.net_table)
        b_export = QtWidgets.QPushButton("📁 Export CSV"); b_export.clicked.connect(self._export)
        lay.addWidget(b_export)
        self._all_artifacts = []

    def _browse(self):
        p = QtWidgets.QFileDialog.getExistingDirectory(self, "Select directory")
        if not p:
            p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select file")
        if p: self.net_src.setText(p)

    def _scan(self):
        src = self.net_src.text().strip()
        if not src: return
        self.count_lbl.setText("Scanning...")
        QtWidgets.QApplication.processEvents()
        if os.path.isdir(src):
            self._all_artifacts = NetworkArtifactExtractor.extract_from_directory(src)
        else:
            self._all_artifacts = NetworkArtifactExtractor.extract_from_file(src, self.inc_private.isChecked())
        self._apply_filter()
        self.log_signal.emit(f"Found {len(self._all_artifacts)} network artifacts in {src}")

    def _apply_filter(self):
        filt = self.filter_cb.currentText().lower()
        search = self.search_edit.text().lower()
        self.net_table.setRowCount(0)
        shown = 0
        for a in self._all_artifacts:
            if filt != "all" and a.artifact_type != filt: continue
            if search and search not in a.value.lower(): continue
            row = self.net_table.rowCount(); self.net_table.insertRow(row)
            colors = {"ipv4":"#a6e3a1","ipv6":"#89b4fa","mac":"#fab387","url":"#cba6f7","email":"#f38ba8"}
            vals = [a.artifact_type.upper(), a.value, os.path.basename(a.source_file), f"0x{a.offset:X}", a.context[:60]]
            for c, v in enumerate(vals):
                item = QtWidgets.QTableWidgetItem(v)
                if c == 0: item.setForeground(QtGui.QColor(colors.get(a.artifact_type, "#cdd6f4")))
                self.net_table.setItem(row, c, item)
            shown += 1
            if shown >= 5000: break
        self.count_lbl.setText(f"{shown} / {len(self._all_artifacts)} artifacts")

    def _export(self):
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save", "network_artifacts.csv", "CSV (*.csv)")
        if not path: return
        with open(path, 'w', newline='', encoding='utf-8') as f:
            w = csv.writer(f)
            w.writerow(["Type","Value","Source","Offset","Context"])
            for a in self._all_artifacts:
                w.writerow([a.artifact_type, a.value, a.source_file, f"0x{a.offset:X}", a.context])


# ═══════════════════════════════════════════════════════════════
#  Tab 13: Forensic Dashboard
# ═══════════════════════════════════════════════════════════════
class ForensicDashboardTab(QtWidgets.QWidget):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QtWidgets.QVBoxLayout(self)
        top = QtWidgets.QHBoxLayout()
        self.dash_src = QtWidgets.QLineEdit(); self.dash_src.setPlaceholderText("Root directory to analyze")
        b_browse = QtWidgets.QPushButton("Browse"); b_browse.clicked.connect(self._browse)
        b_scan = QtWidgets.QPushButton("📊 Generate Dashboard")
        b_scan.setStyleSheet("background:#a6e3a1;color:#11111b;font-weight:bold;padding:10px;font-size:14px;border-radius:6px;")
        b_scan.clicked.connect(self._generate)
        b_report = QtWidgets.QPushButton("📄 Export Evidence Report")
        b_report.setStyleSheet("background:#cba6f7;color:#11111b;font-weight:bold;padding:8px;")
        b_report.clicked.connect(self._gen_report)
        b_dupes = QtWidgets.QPushButton("🔍 Find Duplicates")
        b_dupes.setStyleSheet("background:#fab387;color:#11111b;font-weight:bold;padding:8px;")
        b_dupes.clicked.connect(self._find_dupes)
        top.addWidget(self.dash_src); top.addWidget(b_browse); top.addWidget(b_scan)
        top.addWidget(b_report); top.addWidget(b_dupes)
        lay.addLayout(top)

        # Stats cards
        self.cards_widget = QtWidgets.QWidget()
        self.cards_layout = QtWidgets.QHBoxLayout(self.cards_widget)
        self.card_files = self._make_card("Total Files", "0")
        self.card_dirs = self._make_card("Directories", "0")
        self.card_size = self._make_card("Total Size", "0 B")
        self.card_types = self._make_card("File Types", "0")
        for c in [self.card_files, self.card_dirs, self.card_size, self.card_types]:
            self.cards_layout.addWidget(c)
        lay.addWidget(self.cards_widget)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Horizontal)

        # File type table
        left_w = QtWidgets.QWidget(); ll = QtWidgets.QVBoxLayout(left_w); ll.setContentsMargins(0,0,0,0)
        ll.addWidget(QtWidgets.QLabel("📁 File Type Distribution"))
        self.type_table = QtWidgets.QTableWidget()
        self.type_table.setColumnCount(3)
        self.type_table.setHorizontalHeaderLabels(["Extension", "Count", "% of Total"])
        self.type_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        ll.addWidget(self.type_table)
        splitter.addWidget(left_w)

        # Largest files + pie chart
        right_w = QtWidgets.QWidget(); rl = QtWidgets.QVBoxLayout(right_w); rl.setContentsMargins(0,0,0,0)
        self.pie_widget = PieChartWidget()
        self.pie_widget.setMaximumHeight(200)
        rl.addWidget(QtWidgets.QLabel("📊 File Type Chart"))
        rl.addWidget(self.pie_widget)
        rl.addWidget(QtWidgets.QLabel("📦 Top 20 Largest Files"))
        self.large_table = QtWidgets.QTableWidget()
        self.large_table.setColumnCount(2)
        self.large_table.setHorizontalHeaderLabels(["Path", "Size"])
        self.large_table.horizontalHeader().setSectionResizeMode(QtWidgets.QHeaderView.Stretch)
        rl.addWidget(self.large_table)
        splitter.addWidget(right_w)
        splitter.setSizes([500, 500])
        lay.addWidget(splitter)

        # Duplicates area
        self.dupes_edit = QtWidgets.QPlainTextEdit()
        self.dupes_edit.setReadOnly(True)
        self.dupes_edit.setMaximumHeight(120)
        self.dupes_edit.setStyleSheet("background:#11111b;color:#fab387;font-family:Courier New;")
        lay.addWidget(self.dupes_edit)
        self._report_data = None

    def _browse(self):
        p = QtWidgets.QFileDialog.getExistingDirectory(self, "Select root directory")
        if p: self.dash_src.setText(p)

    def _make_card(self, label, value):
        w = QtWidgets.QFrame()
        w.setStyleSheet("background:#1e1e3a;border-radius:10px;padding:10px;")
        l = QtWidgets.QVBoxLayout(w)
        val_lbl = QtWidgets.QLabel(value)
        val_lbl.setStyleSheet("font-size:22px;font-weight:bold;color:#89b4fa;")
        val_lbl.setAlignment(QtCore.Qt.AlignCenter)
        lbl = QtWidgets.QLabel(label)
        lbl.setStyleSheet("color:#8080a0;font-size:11px;")
        lbl.setAlignment(QtCore.Qt.AlignCenter)
        l.addWidget(val_lbl); l.addWidget(lbl)
        w._val_lbl = val_lbl
        return w

    def _generate(self):
        src = self.dash_src.text().strip()
        if not src or not os.path.isdir(src): return
        self._report_data = ForensicStats.calculate(src)
        d = self._report_data
        self.card_files._val_lbl.setText(f"{d.total_files:,}")
        self.card_dirs._val_lbl.setText(f"{d.total_dirs:,}")
        self.card_size._val_lbl.setText(_fmt(d.total_size))
        self.card_types._val_lbl.setText(str(len(d.file_type_counts)))
        # Type table
        self.type_table.setRowCount(0)
        sorted_types = sorted(d.file_type_counts.items(), key=lambda x: -x[1])
        for ext, cnt in sorted_types:
            row = self.type_table.rowCount(); self.type_table.insertRow(row)
            pct = (cnt / d.total_files * 100) if d.total_files else 0
            self.type_table.setItem(row, 0, QtWidgets.QTableWidgetItem(ext))
            self.type_table.setItem(row, 1, QtWidgets.QTableWidgetItem(str(cnt)))
            self.type_table.setItem(row, 2, QtWidgets.QTableWidgetItem(f"{pct:.1f}%"))
        # Pie chart
        self.pie_widget.set_data(sorted_types[:10])
        # Largest files
        self.large_table.setRowCount(0)
        for path, size in d.top_largest[:20]:
            row = self.large_table.rowCount(); self.large_table.insertRow(row)
            self.large_table.setItem(row, 0, QtWidgets.QTableWidgetItem(path))
            self.large_table.setItem(row, 1, QtWidgets.QTableWidgetItem(_fmt(size)))
        self.log_signal.emit(f"Dashboard: {d.total_files} files, {_fmt(d.total_size)}")

    def _gen_report(self):
        if not self._report_data:
            QtWidgets.QMessageBox.warning(self, "No Data", "Generate dashboard first"); return
        path, filt = QtWidgets.QFileDialog.getSaveFileName(self, "Save Report", "forensic_report.pdf", "PDF Report (*.pdf);;HTML Report (*.html)")
        if not path: return
        self._report_data.case_name = "VMFS6 Forensic Analysis"
        self._report_data.examiner = "VMFS6 Framework"
        self._report_data.date = time.strftime('%Y-%m-%d %H:%M:%S')
        
        # Generate HTML first
        html_str = EvidenceReportGenerator.generate_html(self._report_data, path if "HTML" in filt else os.path.join(os.environ.get('TEMP', '.'), 'tmp_report.html'))
        
        # Render to PDF if selected
        if "PDF" in filt:
            self.log_signal.emit("Rendering High-Resolution PDF... please wait.")
            QtWidgets.QApplication.processEvents()
            doc = QtGui.QTextDocument()
            doc.setHtml(html_str)
            printer = QtPrintSupport.QPrinter(QtPrintSupport.QPrinter.HighResolution)
            printer.setOutputFormat(QtPrintSupport.QPrinter.PdfFormat)
            printer.setOutputFileName(path)
            doc.print_(printer)
            
        self.log_signal.emit(f"Report saved: {path}")

    def _find_dupes(self):
        src = self.dash_src.text().strip()
        if not src or not os.path.isdir(src): return
        self.dupes_edit.setPlainText("Scanning for duplicates...")
        QtWidgets.QApplication.processEvents()
        dupes = ForensicStats.find_duplicates(src)
        if dupes:
            lines = [f"Found {len(dupes)} duplicate groups:\n"]
            for h, paths in list(dupes.items())[:50]:
                lines.append(f"  MD5: {h}")
                for p in paths: lines.append(f"    → {p}")
                lines.append("")
            self.dupes_edit.setPlainText("\n".join(lines))
        else:
            self.dupes_edit.setPlainText("No duplicate files found.")


class PieChartWidget(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self._data = []
        self.setMinimumHeight(180)

    def set_data(self, data):
        self._data = data
        self.update()

    def paintEvent(self, event):
        if not self._data: return
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy = w // 3, h // 2
        radius = min(cx, cy) - 10
        total = sum(c for _, c in self._data)
        if total == 0: return
        colors = ["#89b4fa","#a6e3a1","#f38ba8","#fab387","#cba6f7","#f9e2af","#94e2d5","#74c7ec","#f5c2e7","#b4befe"]
        start = 0
        for i, (ext, count) in enumerate(self._data):
            span = int(count / total * 360 * 16)
            color = QtGui.QColor(colors[i % len(colors)])
            painter.setBrush(color)
            painter.setPen(QtCore.Qt.NoPen)
            painter.drawPie(cx - radius, cy - radius, radius*2, radius*2, start, span)
            start += span
        # Legend
        lx = cx * 2 + 20
        for i, (ext, count) in enumerate(self._data):
            y = 15 + i * 18
            painter.setBrush(QtGui.QColor(colors[i % len(colors)]))
            painter.drawRect(lx, y, 12, 12)
            painter.setPen(QtGui.QColor(200, 200, 200))
            painter.setFont(QtGui.QFont("Segoe UI", 9))
            painter.drawText(lx + 18, y + 11, f"{ext} ({count})")
            painter.setPen(QtCore.Qt.NoPen)
        painter.end()
