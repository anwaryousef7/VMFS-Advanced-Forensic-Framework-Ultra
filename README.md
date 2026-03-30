# VMFS6 Advanced Forensic Framework Ultra

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![PyQt5](https://img.shields.io/badge/PyQt5-GUI-green)
![Forensics](https://img.shields.io/badge/Forensics-VMware_VMFS6-red)

A comprehensive, world-class Digital Forensics and Incident Response (DFIR) platform fully dedicated to analyzing VMware VMFS (Virtual Machine File System) versions 5 and 6, VMDK virtual disks, and the memory spaces of ESXi hosts.

---

## 🚀 Key Features (Phases 1-3)

### 1. **Native Block Extraction (No OS Mount Required)**
Bypasses the Windows/Linux OS entirely by parsing VMFS `.fdc.sf` (File Descriptor Cache) files and precisely reconstructing physical extents, Direct, Indirect, and Double Indirect blocks natively in Python without requiring `vmfs6-tools`.

### 2. **Massive Scale Bit-Stream Imaging (10TB+)**
Designed to handle massive RAID arrays and physical drives. Supports up to 256MB asynchronous data chunking for fast Disk-to-Image (DD/RAW) transfers without experiencing memory starvation or integer-overflow issues on ETA calculators.

### 3. **Ransomware Analyzer & Decryptor Simulator (ESXiArgs / Akira)**
Integrates advanced mathematical heuristics to detect high-entropy encryption bands within `.vmdk-flat` ranges. Detects ESXiArgs partial encryption boundaries and automatically attempts to extract remnant `RSA Public Keys` or parameters from encrypted `.args` and `.vmen` payloads.

### 4. **YARA & Volatility 3 Memory Hooks**
Contains an integrated `yara-python` scanner for analyzing Extents, and directly bridges via subprocess to `vol.exe` to run Memory Forensics checks (`windows.pslist`, `linux.bash`) against VMware `.vmem` and `.vmsn` states.

### 5. **Windows OS Artifact Parsing**
Directly integrates `python-registry` and `python-evtx` to allow investigators to open recovered Windows User Hives (`NTUSER.DAT`, `SYSTEM`) and Windows Event Logs (`.evtx`) directly within the tool as an interactive tree or data-grid.

### 6. **16 Specialized DFIR Dashboard Tabs**
* **VMFS Structure & Journal**: Visual interactive rendering of Superblocks, Inodes, and Journal TXs.
* **VMDK Analyzer**: Reconstruct Snapshot Parent-Child Chains and Sparse Grain allocations.
* **Entropy Visualizer**: Generates localized heatmaps of Encrypted/Compressed chunks.
* **Deleted Recovery**: Carves out orphaned file descriptors for deleted file tracking.
* **MACB Super Timeline Generator**: Instant export of VMFS timelines spanning Modify, Access, Change, and Born dates into an analytics-ready `.csv`.
* **Professional PDF Evidence Reports**: Export all acquired hashes, dates, and network artifacts (`IP, MAC, URL, Email`) directly into high-resolution, un-editable PDFs for court submission.

### 7. **GPU / HPC Accelerated Processing**
Built-in `cuda_engine.py` wrapper ready to distribute hashing and cryptographic verifications to Numba (PyCUDA) and multiprocessing arrays, achieving GB/second scanning speeds for hyper-scale analysis.

---

## 🛠️ Requirements & Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/AnwarYousef/vmfs-forensic-framework-ultra.git
   cd vmfs-forensic-framework-ultra
   ```

2. **Install all dependencies:**
   It is highly recommended to use a virtual environment (`venv`).
   ```bash
   pip install -r requirements.txt
   ```

3. **Launch the Application:**
   ```bash
   python main_app.py
   ```

---

## 📌 Dependencies map (`requirements.txt`)
* `PyQt5` - For the modern 16-tab graphical user interface
* `psutil` - Cross-platform physical drive and metric enumeration
* `yara-python` - For Advanced Malware/Ransomware signature matching
* `python-registry` - For reading NTUSER.DAT/SYSTEM Hives natively
* `python-evtx` - For rendering Windows Event Log structures natively
* `numpy` - Vectorized calculations applied in Entropy visualizations
* `numba` - (Optional) To leverage CUDA acceleration on NVIDIA systems

---
**Developed by:** Anwar Yousef 🔬
