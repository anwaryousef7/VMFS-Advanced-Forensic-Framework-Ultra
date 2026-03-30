"""
Advanced Forensic Analysis Engine
===================================
Deep file signature scanning, entropy analysis, network artifact extraction,
ESXi config parsing, hash database, and evidence report generation.
"""

import os
import re
import math
import time
import struct
import hashlib
import csv
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional, Callable, Set
from collections import Counter


# ═══════════════════════════════════════════════════════════════════════════
#  Constants & Signature Database
# ═══════════════════════════════════════════════════════════════════════════

FILE_SIGNATURES = [
    # (magic_bytes, offset, extension, description, category)
    # ── Executables ──
    (b"\x4D\x5A",                0, "EXE/DLL",    "Windows PE Executable",          "Executable"),
    (b"\x7FELF",                 0, "ELF",        "Linux ELF Binary",               "Executable"),
    (b"\xCE\xFA\xED\xFE",       0, "MACHO32",    "Mach-O 32-bit",                  "Executable"),
    (b"\xCF\xFA\xED\xFE",       0, "MACHO64",    "Mach-O 64-bit",                  "Executable"),
    (b"\xCA\xFE\xBA\xBE",       0, "CLASS",      "Java Class File",                "Executable"),
    (b"#!",                       0, "SCRIPT",     "Shell/Script File",              "Executable"),
    # ── Images ──
    (b"\x89PNG\r\n\x1a\n",      0, "PNG",        "PNG Image",                       "Image"),
    (b"\xFF\xD8\xFF",            0, "JPEG",       "JPEG Image",                      "Image"),
    (b"GIF87a",                  0, "GIF",        "GIF Image (87a)",                 "Image"),
    (b"GIF89a",                  0, "GIF",        "GIF Image (89a)",                 "Image"),
    (b"BM",                      0, "BMP",        "Bitmap Image",                    "Image"),
    (b"\x00\x00\x01\x00",       0, "ICO",        "Windows Icon",                    "Image"),
    (b"II\x2A\x00",             0, "TIFF",       "TIFF Image (LE)",                 "Image"),
    (b"MM\x00\x2A",             0, "TIFF",       "TIFF Image (BE)",                 "Image"),
    (b"RIFF",                    0, "WEBP",       "WebP/RIFF Image",                 "Image"),
    # ── Archives ──
    (b"PK\x03\x04",             0, "ZIP",        "ZIP/DOCX/XLSX/JAR Archive",       "Archive"),
    (b"PK\x05\x06",             0, "ZIP",        "ZIP Archive (empty)",             "Archive"),
    (b"\x1F\x8B",               0, "GZ",         "GZIP Compressed",                 "Archive"),
    (b"BZh",                     0, "BZ2",        "BZIP2 Compressed",                "Archive"),
    (b"\xFD7zXZ\x00",           0, "XZ",         "XZ Compressed",                   "Archive"),
    (b"Rar!\x1A\x07",           0, "RAR",        "RAR Archive",                     "Archive"),
    (b"7z\xBC\xAF\x27\x1C",    0, "7Z",         "7-Zip Archive",                   "Archive"),
    (b"\x1F\x9D",               0, "Z",          "LZW Compressed",                  "Archive"),
    (b"\x04\x22\x4D\x18",       0, "LZ4",        "LZ4 Compressed",                  "Archive"),
    (b"\x28\xB5\x2F\xFD",       0, "ZSTD",       "Zstandard Compressed",            "Archive"),
    # ── Documents ──
    (b"%PDF",                    0, "PDF",        "PDF Document",                    "Document"),
    (b"\xD0\xCF\x11\xE0",       0, "OLE2",       "OLE2 (DOC/XLS/PPT)",             "Document"),
    (b"{\\rtf",                  0, "RTF",        "Rich Text Format",                "Document"),
    # ── Video/Audio ──
    (b"\x00\x00\x00\x14ftyp",   0, "MP4",        "MP4/MOV Video",                   "Video"),
    (b"\x00\x00\x00\x18ftyp",   0, "MP4",        "MP4/MOV Video (18)",              "Video"),
    (b"\x00\x00\x00\x20ftyp",   0, "MP4",        "MP4/3GP Video",                   "Video"),
    (b"\x1A\x45\xDF\xA3",       0, "MKV",        "Matroska/WebM Video",             "Video"),
    (b"OggS",                    0, "OGG",        "OGG Media",                       "Audio"),
    (b"fLaC",                    0, "FLAC",       "FLAC Audio",                      "Audio"),
    (b"ID3",                     0, "MP3",        "MP3 Audio (ID3)",                 "Audio"),
    (b"\xFF\xFB",               0, "MP3",        "MP3 Audio (sync)",                "Audio"),
    (b"\xFF\xF3",               0, "MP3",        "MP3 Audio (MPEG2)",               "Audio"),
    (b"RIFF",                    0, "WAV",        "WAV/AVI (RIFF)",                  "Audio"),
    # ── Database ──
    (b"SQLite format 3",        0, "SQLITE",     "SQLite Database",                 "Database"),
    # ── VMware ──
    (b"KDMV",                    0, "VMDK",       "VMDK Sparse Extent",              "VMware"),
    (b"\x7FVMDK",               0, "VMDK",       "VMDK Disk Image",                 "VMware"),
    (b"COWD",                    0, "VMDK",       "VMDK COW Disk",                   "VMware"),
    (b"# Disk DescriptorFile",  0, "VMDK",       "VMDK Descriptor",                 "VMware"),
    (b"VMFS",                    0, "VMFS",       "VMFS Filesystem",                 "VMware"),
    (b"\x0d\xd0\x01\xc0",       0, "VMFS",       "VMFS Volume Header",              "VMware"),
    # ── Disk Images ──
    (b"QCOW",                    0, "QCOW",       "QCOW Disk Image",                "DiskImage"),
    (b"QFI\xFB",                0, "QCOW2",      "QCOW2 Disk Image",               "DiskImage"),
    (b"conectix",                0, "VHD",        "VHD Disk Image",                  "DiskImage"),
    (b"vhdxfile",                0, "VHDX",       "VHDX Disk Image",                 "DiskImage"),
    # ── System ──
    (b"\xEB\x3C\x90",           0, "BOOT",       "FAT Boot Sector",                 "System"),
    (b"\xEB\x52\x90NTFS",       0, "NTFS",       "NTFS Boot Sector",                "System"),
    (b"\x55\xAA",               510, "MBR",       "MBR Boot Signature",              "System"),
    (b"EFI PART",                0, "GPT",        "GPT Header",                      "System"),
    # ── Crypto ──
    (b"\x00\x00\x00\x00\x00\x00\x00\x00", 0, "ENC", "Possible Encrypted (null header)", "Encrypted"),
    # ── Text ──
    (b"\xEF\xBB\xBF",           0, "UTF8BOM",    "UTF-8 BOM Text",                 "Text"),
    (b"\xFF\xFE",               0, "UTF16LE",    "UTF-16 LE Text",                 "Text"),
    (b"\xFE\xFF",               0, "UTF16BE",    "UTF-16 BE Text",                 "Text"),
]


@dataclass
class SignatureScanResult:
    """Result of file signature scanning"""
    filepath: str = ""
    offset: int = 0
    signature: str = ""
    description: str = ""
    category: str = ""
    context_hex: str = ""
    context_ascii: str = ""


@dataclass
class EntropyBlock:
    """Entropy value for a single block"""
    offset: int = 0
    size: int = 0
    entropy: float = 0.0
    classification: str = ""  # "text", "code", "compressed", "encrypted", "zero"
    

@dataclass
class EntropyResult:
    """Complete entropy analysis result"""
    filepath: str = ""
    file_size: int = 0
    block_size: int = 0
    overall_entropy: float = 0.0
    blocks: List[EntropyBlock] = field(default_factory=list)
    classification: str = ""
    encrypted_regions: List[Tuple[int, int]] = field(default_factory=list)
    compressed_regions: List[Tuple[int, int]] = field(default_factory=list)
    text_regions: List[Tuple[int, int]] = field(default_factory=list)
    zero_regions: List[Tuple[int, int]] = field(default_factory=list)
    histogram: List[int] = field(default_factory=list)  # 256 bins


@dataclass
class NetworkArtifact:
    """Extracted network artifact"""
    artifact_type: str = ""  # "ipv4", "ipv6", "mac", "url", "email", "domain"
    value: str = ""
    source_file: str = ""
    offset: int = 0
    context: str = ""


@dataclass
class VMXConfig:
    """Parsed VMX configuration"""
    filepath: str = ""
    display_name: str = ""
    guest_os: str = ""
    num_vcpus: int = 0
    mem_size_mb: int = 0
    
    # Hardware
    scsi_adapters: List[Dict] = field(default_factory=list)
    network_adapters: List[Dict] = field(default_factory=list)
    disks: List[Dict] = field(default_factory=list)
    usb_devices: List[Dict] = field(default_factory=list)
    cdrom_devices: List[Dict] = field(default_factory=list)
    serial_ports: List[Dict] = field(default_factory=list)
    
    # Security / Forensics
    uuid_bios: str = ""
    uuid_location: str = ""
    mac_addresses: List[str] = field(default_factory=list)
    shared_folders: List[Dict] = field(default_factory=list)
    snapshot_info: str = ""
    
    # All key-value pairs
    all_entries: Dict[str, str] = field(default_factory=dict)


@dataclass
class ForensicReportData:
    """Data for forensic report generation"""
    case_name: str = ""
    examiner: str = ""
    date: str = ""
    
    # Volume info
    volume_label: str = ""
    volume_uuid: str = ""
    volume_size: str = ""
    
    # Files
    total_files: int = 0
    total_dirs: int = 0
    total_size: int = 0
    file_type_counts: Dict[str, int] = field(default_factory=dict)
    top_largest: List[Tuple[str, int]] = field(default_factory=list)
    
    # Hashes
    file_hashes: List[Dict] = field(default_factory=list)
    
    # Findings
    findings: List[str] = field(default_factory=list)
    timeline_entries: List[Dict] = field(default_factory=list)
    

# ═══════════════════════════════════════════════════════════════════════════
#  Deep Signature Scanner
# ═══════════════════════════════════════════════════════════════════════════

class DeepSignatureScanner:
    """
    Scan files or raw data for known file signatures (magic bytes).
    Supports scanning at arbitrary offsets for file carving.
    """

    @classmethod
    def scan_file(cls, filepath: str, scan_depth: int = 0,
                  callback: Callable = None) -> List[SignatureScanResult]:
        """Scan a file for known signatures"""
        results = []
        try:
            file_size = os.path.getsize(filepath)
            if scan_depth == 0:
                scan_depth = min(file_size, 100 * 1024 * 1024)  # 100MB max
            
            with open(filepath, "rb") as f:
                # Read in chunks
                chunk_size = 4 * 1024 * 1024  # 4MB chunks
                offset = 0
                
                while offset < scan_depth:
                    f.seek(offset)
                    data = f.read(chunk_size)
                    if not data:
                        break
                    
                    chunk_results = cls.scan_bytes(data, offset, filepath)
                    results.extend(chunk_results)
                    
                    offset += chunk_size - 64  # Overlap to catch boundary signatures
                    
                    if callback:
                        callback(offset, scan_depth, len(results))
                        
        except Exception:
            pass
        return results

    @classmethod
    def scan_bytes(cls, data: bytes, base_offset: int = 0, 
                   source: str = "") -> List[SignatureScanResult]:
        """Scan raw bytes for signatures"""
        results = []
        
        for magic, sig_offset, ext, desc, category in FILE_SIGNATURES:
            # Search for magic at expected offset within data
            if sig_offset == 0:
                # Search throughout the data (for carving)
                start = 0
                while start < len(data):
                    idx = data.find(magic, start)
                    if idx == -1:
                        break
                    
                    result = SignatureScanResult()
                    result.filepath = source
                    result.offset = base_offset + idx
                    result.signature = ext
                    result.description = desc
                    result.category = category
                    
                    # Context
                    ctx = data[idx:idx+32]
                    result.context_hex = " ".join(f"{b:02X}" for b in ctx)
                    result.context_ascii = "".join(chr(b) if 32 <= b < 127 else "." for b in ctx)
                    
                    results.append(result)
                    start = idx + len(magic)
            else:
                # Check at specific offset
                if sig_offset + len(magic) <= len(data):
                    if data[sig_offset:sig_offset+len(magic)] == magic:
                        result = SignatureScanResult()
                        result.filepath = source
                        result.offset = base_offset + sig_offset
                        result.signature = ext
                        result.description = desc
                        result.category = category
                        ctx = data[sig_offset:sig_offset+32]
                        result.context_hex = " ".join(f"{b:02X}" for b in ctx)
                        results.append(result)
        
        return results

    @classmethod
    def scan_directory(cls, dirpath: str, recursive: bool = True,
                       callback: Callable = None) -> List[SignatureScanResult]:
        """Scan all files in a directory"""
        results = []
        file_count = 0
        
        walker = os.walk(dirpath) if recursive else [(dirpath, [], os.listdir(dirpath))]
        for root, _, files in walker:
            for fname in files:
                filepath = os.path.join(root, fname)
                try:
                    # Only scan first 4KB of each file for speed
                    with open(filepath, "rb") as f:
                        data = f.read(4096)
                    file_results = cls.scan_bytes(data, 0, filepath)
                    # Only keep first match per file (most likely correct)
                    if file_results:
                        results.append(file_results[0])
                except Exception:
                    pass
                
                file_count += 1
                if callback and file_count % 50 == 0:
                    callback(file_count, len(results))
        
        return results


# ═══════════════════════════════════════════════════════════════════════════
#  Entropy Analyzer
# ═══════════════════════════════════════════════════════════════════════════

class EntropyAnalyzer:
    """
    Block-level entropy analysis for detecting encrypted/compressed regions.
    
    Entropy values:
    - 0.0: All same byte (e.g., zero-filled)
    - ~3.0-5.0: Typical text/code
    - ~6.0-7.0: Compressed data
    - ~7.5-8.0: Encrypted or random data
    """

    @classmethod
    def analyze_file(cls, filepath: str, block_size: int = 4096,
                     callback: Callable = None) -> EntropyResult:
        """Analyze entropy of entire file"""
        result = EntropyResult()
        result.filepath = filepath
        result.block_size = block_size
        
        try:
            result.file_size = os.path.getsize(filepath)
            overall_freq = [0] * 256
            
            with open(filepath, "rb") as f:
                offset = 0
                while True:
                    data = f.read(block_size)
                    if not data:
                        break
                    
                    block = EntropyBlock()
                    block.offset = offset
                    block.size = len(data)
                    block.entropy = cls.calculate_entropy(data)
                    block.classification = cls.classify_entropy(block.entropy, data)
                    result.blocks.append(block)
                    
                    # Update overall frequency
                    for b in data:
                        overall_freq[b] += 1
                    
                    offset += len(data)
                    
                    if callback and len(result.blocks) % 100 == 0:
                        callback(offset, result.file_size, len(result.blocks))
            
            # Overall entropy
            result.histogram = overall_freq
            result.overall_entropy = cls._entropy_from_freq(overall_freq, result.file_size)
            result.classification = cls.classify_entropy(result.overall_entropy)
            
            # Identify regions
            cls._identify_regions(result)
            
        except Exception:
            pass
        
        return result

    @classmethod
    def analyze_bytes(cls, data: bytes, block_size: int = 256) -> EntropyResult:
        """Analyze entropy of raw bytes"""
        result = EntropyResult()
        result.file_size = len(data)
        result.block_size = block_size
        
        overall_freq = [0] * 256
        
        for i in range(0, len(data), block_size):
            chunk = data[i:i+block_size]
            block = EntropyBlock()
            block.offset = i
            block.size = len(chunk)
            block.entropy = cls.calculate_entropy(chunk)
            block.classification = cls.classify_entropy(block.entropy, chunk)
            result.blocks.append(block)
            
            for b in chunk:
                overall_freq[b] += 1
        
        result.histogram = overall_freq
        result.overall_entropy = cls._entropy_from_freq(overall_freq, len(data))
        result.classification = cls.classify_entropy(result.overall_entropy)
        cls._identify_regions(result)
        
        return result

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """Calculate Shannon entropy of data block"""
        if not data:
            return 0.0
        freq = Counter(data)
        n = len(data)
        entropy = 0.0
        for count in freq.values():
            if count > 0:
                p = count / n
                entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def classify_entropy(entropy: float, data: bytes = None) -> str:
        """Classify entropy value"""
        if data and all(b == 0 for b in data):
            return "zero"
        if entropy < 0.5:
            return "zero"
        elif entropy < 3.5:
            return "structured"
        elif entropy < 5.5:
            return "text"
        elif entropy < 6.5:
            return "code"
        elif entropy < 7.5:
            return "compressed"
        else:
            return "encrypted"

    @staticmethod
    def _entropy_from_freq(freq: List[int], total: int) -> float:
        if total == 0:
            return 0.0
        entropy = 0.0
        for count in freq:
            if count > 0:
                p = count / total
                entropy -= p * math.log2(p)
        return entropy

    @classmethod
    def _identify_regions(cls, result: EntropyResult):
        """Identify contiguous regions of same classification"""
        if not result.blocks:
            return
        
        current_class = result.blocks[0].classification
        region_start = result.blocks[0].offset
        
        for block in result.blocks[1:]:
            if block.classification != current_class:
                region_end = block.offset
                region = (region_start, region_end)
                
                if current_class == "encrypted":
                    result.encrypted_regions.append(region)
                elif current_class == "compressed":
                    result.compressed_regions.append(region)
                elif current_class in ("text", "structured", "code"):
                    result.text_regions.append(region)
                elif current_class == "zero":
                    result.zero_regions.append(region)
                
                current_class = block.classification
                region_start = block.offset


# ═══════════════════════════════════════════════════════════════════════════
#  Network Artifact Extractor
# ═══════════════════════════════════════════════════════════════════════════

class NetworkArtifactExtractor:
    """Extract network-related artifacts (IPs, MACs, URLs, emails) from binary data."""

    # Regex patterns
    IPV4_PATTERN = re.compile(
        rb'(?:^|(?<=[\s\x00-\x1f\x7f-\xff]))(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:[\s\x00-\x1f\x7f-\xff]|$)')
    IPV6_PATTERN = re.compile(
        rb'(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}')
    MAC_PATTERN = re.compile(
        rb'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}')
    URL_PATTERN = re.compile(
        rb'https?://[\w\-._~:/?#\[\]@!$&\'()*+,;=%]+')
    EMAIL_PATTERN = re.compile(
        rb'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
    DOMAIN_PATTERN = re.compile(
        rb'(?:[\w-]+\.)+(?:com|org|net|edu|gov|mil|int|info|io|co|uk|de|fr|es|ru|cn|jp|kr|au|ca|br|in|mx)[^\w]')

    # Private/reserved IPs to filter
    PRIVATE_RANGES = {
        '0.', '10.', '127.', '169.254.', '172.16.', '172.17.', '172.18.', 
        '172.19.', '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
        '172.25.', '172.26.', '172.27.', '172.28.', '172.29.', '172.30.',
        '172.31.', '192.168.', '224.', '240.', '255.255.255.255'
    }

    @classmethod
    def extract_from_file(cls, filepath: str, include_private: bool = True,
                          callback: Callable = None) -> List[NetworkArtifact]:
        """Extract network artifacts from a file"""
        results = []
        try:
            file_size = os.path.getsize(filepath)
            chunk_size = 4 * 1024 * 1024
            
            with open(filepath, "rb") as f:
                offset = 0
                while True:
                    data = f.read(chunk_size)
                    if not data:
                        break
                    
                    chunk_results = cls.extract_from_bytes(
                        data, offset, filepath, include_private)
                    results.extend(chunk_results)
                    
                    offset += len(data)
                    if callback:
                        callback(offset, file_size, len(results))
                        
        except Exception:
            pass
        return results

    @classmethod
    def extract_from_bytes(cls, data: bytes, base_offset: int = 0,
                           source: str = "", include_private: bool = True) -> List[NetworkArtifact]:
        """Extract from raw bytes"""
        results = []
        seen = set()
        
        # IPv4
        for m in cls.IPV4_PATTERN.finditer(data):
            ip = m.group(1).decode('ascii', errors='ignore')
            # Validate octets
            try:
                octets = [int(o) for o in ip.split('.')]
                if all(0 <= o <= 255 for o in octets):
                    if not include_private and any(ip.startswith(p) for p in cls.PRIVATE_RANGES):
                        continue
                    key = ('ipv4', ip)
                    if key not in seen:
                        seen.add(key)
                        results.append(NetworkArtifact(
                            "ipv4", ip, source, base_offset + m.start(),
                            cls._context(data, m.start())))
            except: pass
        
        # IPv6
        for m in cls.IPV6_PATTERN.finditer(data):
            ip = m.group(0).decode('ascii', errors='ignore')
            key = ('ipv6', ip)
            if key not in seen:
                seen.add(key)
                results.append(NetworkArtifact(
                    "ipv6", ip, source, base_offset + m.start(),
                    cls._context(data, m.start())))
        
        # MAC addresses
        for m in cls.MAC_PATTERN.finditer(data):
            mac = m.group(0).decode('ascii', errors='ignore').upper()
            key = ('mac', mac)
            if key not in seen:
                seen.add(key)
                results.append(NetworkArtifact(
                    "mac", mac, source, base_offset + m.start(),
                    cls._context(data, m.start())))
        
        # URLs
        for m in cls.URL_PATTERN.finditer(data):
            url = m.group(0).decode('utf-8', errors='replace')
            if len(url) > 10:
                key = ('url', url[:200])
                if key not in seen:
                    seen.add(key)
                    results.append(NetworkArtifact(
                        "url", url[:500], source, base_offset + m.start(),
                        cls._context(data, m.start())))
        
        # Emails
        for m in cls.EMAIL_PATTERN.finditer(data):
            email = m.group(0).decode('ascii', errors='ignore')
            key = ('email', email)
            if key not in seen:
                seen.add(key)
                results.append(NetworkArtifact(
                    "email", email, source, base_offset + m.start(),
                    cls._context(data, m.start())))
        
        return results

    @staticmethod
    def _context(data: bytes, offset: int, radius: int = 32) -> str:
        start = max(0, offset - radius)
        end = min(len(data), offset + radius)
        snippet = data[start:end]
        return "".join(chr(b) if 32 <= b < 127 else "." for b in snippet)

    @classmethod
    def extract_from_directory(cls, dirpath: str, recursive: bool = True,
                               callback: Callable = None) -> List[NetworkArtifact]:
        """Extract network artifacts from all files in directory"""
        results = []
        file_count = 0
        walker = os.walk(dirpath) if recursive else [(dirpath, [], os.listdir(dirpath))]
        for root, _, files in walker:
            for fname in files:
                filepath = os.path.join(root, fname)
                file_results = cls.extract_from_file(filepath, include_private=True)
                results.extend(file_results)
                file_count += 1
                if callback and file_count % 10 == 0:
                    callback(file_count, len(results))
        return results


# ═══════════════════════════════════════════════════════════════════════════
#  ESXi Configuration Parser
# ═══════════════════════════════════════════════════════════════════════════

class ESXiConfigParser:
    """Parse VMware ESXi .vmx configuration files."""

    @classmethod
    def parse_vmx(cls, filepath: str) -> VMXConfig:
        """Parse a .vmx file into structured config"""
        config = VMXConfig()
        config.filepath = filepath
        
        try:
            with open(filepath, 'r', errors='replace') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#') or line.startswith('.'):
                        continue
                    
                    if '=' not in line:
                        continue
                    
                    key, _, val = line.partition('=')
                    key = key.strip().strip('"')
                    val = val.strip().strip('"')
                    config.all_entries[key] = val
            
            # Extract known fields
            config.display_name = config.all_entries.get('displayName', '')
            config.guest_os = config.all_entries.get('guestOS', '')
            
            try: config.num_vcpus = int(config.all_entries.get('numvcpus', '1'))
            except: config.num_vcpus = 1
            
            try: config.mem_size_mb = int(config.all_entries.get('memsize', '0'))
            except: config.mem_size_mb = 0
            
            config.uuid_bios = config.all_entries.get('uuid.bios', '')
            config.uuid_location = config.all_entries.get('uuid.location', '')
            config.snapshot_info = config.all_entries.get('snapshot.action', '')
            
            # Extract hardware components
            cls._extract_network_adapters(config)
            cls._extract_disks(config)
            cls._extract_usb(config)
            cls._extract_cdrom(config)
            cls._extract_shared_folders(config)
            
        except Exception:
            pass
        
        return config
    
    @classmethod
    def _extract_network_adapters(cls, config: VMXConfig):
        adapter_nums = set()
        for key in config.all_entries:
            m = re.match(r'ethernet(\d+)\.', key)
            if m:
                adapter_nums.add(int(m.group(1)))
        
        for num in sorted(adapter_nums):
            prefix = f'ethernet{num}'
            adapter = {
                'index': num,
                'present': config.all_entries.get(f'{prefix}.present', 'FALSE'),
                'type': config.all_entries.get(f'{prefix}.virtualDev', 'unknown'),
                'network': config.all_entries.get(f'{prefix}.networkName', ''),
                'mac': config.all_entries.get(f'{prefix}.generatedAddress', ''),
                'mac_type': config.all_entries.get(f'{prefix}.addressType', ''),
                'connection_type': config.all_entries.get(f'{prefix}.connectionType', ''),
            }
            config.network_adapters.append(adapter)
            if adapter['mac']:
                config.mac_addresses.append(adapter['mac'])
    
    @classmethod
    def _extract_disks(cls, config: VMXConfig):
        disk_patterns = set()
        for key in config.all_entries:
            m = re.match(r'(scsi|sata|ide|nvme)(\d+):(\d+)\.', key)
            if m:
                disk_patterns.add((m.group(1), m.group(2), m.group(3)))
        
        for bus, ctrl, unit in sorted(disk_patterns):
            prefix = f'{bus}{ctrl}:{unit}'
            disk = {
                'bus': bus,
                'controller': ctrl,
                'unit': unit,
                'present': config.all_entries.get(f'{prefix}.present', 'FALSE'),
                'filename': config.all_entries.get(f'{prefix}.fileName', ''),
                'device_type': config.all_entries.get(f'{prefix}.deviceType', ''),
                'mode': config.all_entries.get(f'{prefix}.mode', ''),
                'write_through': config.all_entries.get(f'{prefix}.writeThrough', ''),
            }
            config.disks.append(disk)
    
    @classmethod
    def _extract_usb(cls, config: VMXConfig):
        usb_nums = set()
        for key in config.all_entries:
            m = re.match(r'usb\.device(\d+)\.', key)
            if m:
                usb_nums.add(int(m.group(1)))
        
        for num in sorted(usb_nums):
            prefix = f'usb.device{num}'
            device = {
                'index': num,
                'present': config.all_entries.get(f'{prefix}.present', ''),
                'device_type': config.all_entries.get(f'{prefix}.deviceType', ''),
                'backing': config.all_entries.get(f'{prefix}.backing', ''),
            }
            config.usb_devices.append(device)
    
    @classmethod
    def _extract_cdrom(cls, config: VMXConfig):
        for key in config.all_entries:
            m = re.match(r'(ide|sata)(\d+):(\d+)\.deviceType', key)
            if m and 'cdrom' in config.all_entries[key].lower():
                prefix = f'{m.group(1)}{m.group(2)}:{m.group(3)}'
                cdrom = {
                    'bus': m.group(1),
                    'filename': config.all_entries.get(f'{prefix}.fileName', ''),
                    'present': config.all_entries.get(f'{prefix}.present', ''),
                }
                config.cdrom_devices.append(cdrom)
    
    @classmethod
    def _extract_shared_folders(cls, config: VMXConfig):
        folder_nums = set()
        for key in config.all_entries:
            m = re.match(r'sharedFolder(\d+)\.', key)
            if m:
                folder_nums.add(int(m.group(1)))
        
        for num in sorted(folder_nums):
            prefix = f'sharedFolder{num}'
            folder = {
                'index': num,
                'present': config.all_entries.get(f'{prefix}.present', ''),
                'enabled': config.all_entries.get(f'{prefix}.enabled', ''),
                'host_path': config.all_entries.get(f'{prefix}.hostPath', ''),
                'guest_name': config.all_entries.get(f'{prefix}.guestName', ''),
                'read_access': config.all_entries.get(f'{prefix}.readAccess', ''),
                'write_access': config.all_entries.get(f'{prefix}.writeAccess', ''),
            }
            config.shared_folders.append(folder)


# ═══════════════════════════════════════════════════════════════════════════
#  Hash Database (NSRL-style)
# ═══════════════════════════════════════════════════════════════════════════

class HashDatabase:
    """
    In-memory hash database for known-good/known-bad file matching.
    Supports loading NSRL RDS format CSV files.
    """
    
    def __init__(self):
        self.known_good: Set[str] = set()      # MD5 hashes
        self.known_bad: Set[str] = set()        # MD5 hashes
        self.hash_info: Dict[str, str] = {}     # hash -> description
    
    def load_nsrl_csv(self, filepath: str, is_good: bool = True):
        """Load hashes from NSRL RDS format CSV"""
        target = self.known_good if is_good else self.known_bad
        try:
            with open(filepath, 'r', errors='replace') as f:
                reader = csv.reader(f)
                header = next(reader, None)
                md5_col = 0
                name_col = -1
                
                if header:
                    for i, h in enumerate(header):
                        if 'MD5' in h.upper():
                            md5_col = i
                        elif 'FileName' in h or 'Name' in h:
                            name_col = i
                
                for row in reader:
                    if len(row) > md5_col:
                        h = row[md5_col].strip().lower()
                        if len(h) == 32:
                            target.add(h)
                            if name_col >= 0 and len(row) > name_col:
                                self.hash_info[h] = row[name_col]
        except Exception:
            pass
    
    def load_hashset(self, filepath: str, is_good: bool = True):
        """Load plain text file with one hash per line"""
        target = self.known_good if is_good else self.known_bad
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    h = line.strip().lower()
                    if len(h) == 32:  # MD5
                        target.add(h)
                    elif len(h) == 64:  # SHA256
                        target.add(h)
        except Exception:
            pass
    
    def check_hash(self, hash_value: str) -> Tuple[str, Optional[str]]:
        """Check if hash is known. Returns ('good'/'bad'/'unknown', description)"""
        h = hash_value.lower()
        if h in self.known_bad:
            return 'bad', self.hash_info.get(h, 'Known malicious')
        elif h in self.known_good:
            return 'good', self.hash_info.get(h, 'Known good')
        return 'unknown', None
    
    def check_file(self, filepath: str) -> Tuple[str, str, Optional[str]]:
        """Hash a file and check against database"""
        md5 = hashlib.md5()
        try:
            with open(filepath, 'rb') as f:
                while True:
                    data = f.read(1024 * 1024)
                    if not data:
                        break
                    md5.update(data)
            h = md5.hexdigest()
            status, desc = self.check_hash(h)
            return h, status, desc
        except Exception:
            return '', 'error', None
    
    @property
    def total_hashes(self) -> int:
        return len(self.known_good) + len(self.known_bad)


# ═══════════════════════════════════════════════════════════════════════════
#  Evidence Report Generator
# ═══════════════════════════════════════════════════════════════════════════

class EvidenceReportGenerator:
    """Generate comprehensive HTML forensic evidence reports."""

    @classmethod
    def generate_html(cls, data: ForensicReportData, output_path: str) -> str:
        """Generate HTML report and save to file"""
        html = cls._build_html(data)
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(html)
        except Exception:
            pass
        return html

    @classmethod
    def _build_html(cls, data: ForensicReportData) -> str:
        # File type breakdown
        type_rows = ""
        for ext, count in sorted(data.file_type_counts.items(), key=lambda x: -x[1]):
            type_rows += f"<tr><td>{ext}</td><td>{count:,}</td></tr>\n"
        
        # Top largest files
        large_rows = ""
        for path, size in data.top_largest[:20]:
            large_rows += f"<tr><td>{path}</td><td>{cls._fmt_size(size)}</td></tr>\n"
        
        # File hashes
        hash_rows = ""
        for h in data.file_hashes[:100]:
            status_class = {'good': 'hash-good', 'bad': 'hash-bad'}.get(h.get('status', ''), '')
            hash_rows += (f"<tr class='{status_class}'>"
                         f"<td>{h.get('path', '')}</td>"
                         f"<td><code>{h.get('md5', '')}</code></td>"
                         f"<td><code>{h.get('sha256', '')}</code></td>"
                         f"<td>{h.get('status', 'N/A')}</td></tr>\n")
        
        # Findings
        findings_html = ""
        for finding in data.findings:
            findings_html += f"<li>{finding}</li>\n"
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Forensic Evidence Report - {data.case_name}</title>
<style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: 'Segoe UI', Tahoma, sans-serif; background: #0f0f1a; color: #e0e0e0; padding: 30px; }}
    .header {{ background: linear-gradient(135deg, #1a1a3e, #2a2a5e); padding: 30px; border-radius: 12px; margin-bottom: 30px; border-left: 5px solid #6c63ff; }}
    .header h1 {{ color: #8b7ff7; font-size: 28px; margin-bottom: 8px; }}
    .header p {{ color: #a0a0c0; }}
    .section {{ background: #1a1a2e; border-radius: 10px; padding: 20px; margin-bottom: 20px; border: 1px solid #2a2a4e; }}
    .section h2 {{ color: #6c63ff; border-bottom: 2px solid #6c63ff; padding-bottom: 8px; margin-bottom: 15px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th {{ background: #2a2a4e; color: #8b7ff7; text-align: left; padding: 10px; }}
    td {{ padding: 8px 10px; border-bottom: 1px solid #2a2a3e; }}
    tr:hover {{ background: #1f1f3a; }}
    code {{ background: #2a2a3e; padding: 2px 6px; border-radius: 4px; font-family: 'Courier New', monospace; font-size: 11px; }}
    .stat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; }}
    .stat-card {{ background: #1f1f3a; padding: 20px; border-radius: 8px; text-align: center; }}
    .stat-card .value {{ font-size: 28px; font-weight: bold; color: #6c63ff; }}
    .stat-card .label {{ color: #8080a0; margin-top: 5px; }}
    .hash-bad {{ background: rgba(255, 80, 80, 0.1); }}
    .hash-good {{ background: rgba(80, 255, 80, 0.05); }}
    .finding {{ background: #2a1a1a; border-left: 3px solid #ff6b6b; padding: 10px 15px; margin: 5px 0; border-radius: 0 6px 6px 0; }}
    ul {{ padding-left: 20px; }} li {{ margin: 5px 0; }}
    .footer {{ text-align: center; color: #606080; margin-top: 40px; padding: 20px; border-top: 1px solid #2a2a4e; }}
</style>
</head>
<body>
<div class="header">
    <h1>🔬 Forensic Evidence Report</h1>
    <p><strong>Case:</strong> {data.case_name} &nbsp;|&nbsp; <strong>Examiner:</strong> {data.examiner} &nbsp;|&nbsp; <strong>Date:</strong> {data.date}</p>
</div>

<div class="section">
    <h2>📊 Volume Summary</h2>
    <div class="stat-grid">
        <div class="stat-card"><div class="value">{data.total_files:,}</div><div class="label">Total Files</div></div>
        <div class="stat-card"><div class="value">{data.total_dirs:,}</div><div class="label">Directories</div></div>
        <div class="stat-card"><div class="value">{cls._fmt_size(data.total_size)}</div><div class="label">Total Size</div></div>
        <div class="stat-card"><div class="value">{len(data.file_type_counts)}</div><div class="label">File Types</div></div>
    </div>
    <p style="margin-top:15px;color:#8080a0;"><strong>Label:</strong> {data.volume_label} &nbsp;|&nbsp; <strong>UUID:</strong> {data.volume_uuid}</p>
</div>

<div class="section">
    <h2>📁 File Type Distribution</h2>
    <table><tr><th>Extension</th><th>Count</th></tr>{type_rows}</table>
</div>

<div class="section">
    <h2>📦 Largest Files</h2>
    <table><tr><th>Path</th><th>Size</th></tr>{large_rows}</table>
</div>

<div class="section">
    <h2>🔐 Hash Verification</h2>
    <table><tr><th>File</th><th>MD5</th><th>SHA256</th><th>Status</th></tr>{hash_rows}</table>
</div>

<div class="section">
    <h2>🔍 Findings</h2>
    <ul>{findings_html}</ul>
</div>

<div class="footer">
    Generated by VMFS6 Advanced Forensic Framework Ultra &nbsp;|&nbsp; {data.date}
</div>
</body>
</html>"""
        return html

    @staticmethod
    def _fmt_size(n):
        if isinstance(n, str):
            return n
        for u in ("B", "KB", "MB", "GB", "TB"):
            if n < 1024:
                return f"{n:.1f} {u}"
            n /= 1024
        return f"{n:.1f} PB"


# ═══════════════════════════════════════════════════════════════════════════
#  Forensic Statistics Calculator
# ═══════════════════════════════════════════════════════════════════════════

class ForensicStats:
    """Calculate forensic statistics for a directory tree."""

    @classmethod
    def calculate(cls, root_dir: str, callback: Callable = None) -> ForensicReportData:
        """Walk directory and compute stats"""
        data = ForensicReportData()
        data.date = time.strftime('%Y-%m-%d %H:%M:%S')
        
        file_sizes = []
        file_count = 0
        
        try:
            for dirpath, dirnames, filenames in os.walk(root_dir):
                data.total_dirs += len(dirnames)
                for fname in filenames:
                    filepath = os.path.join(dirpath, fname)
                    try:
                        st = os.stat(filepath)
                        size = st.st_size
                        data.total_files += 1
                        data.total_size += size
                        
                        ext = os.path.splitext(fname)[1].lower() or "(no ext)"
                        data.file_type_counts[ext] = data.file_type_counts.get(ext, 0) + 1
                        
                        file_sizes.append((filepath, size))
                        
                        file_count += 1
                        if callback and file_count % 200 == 0:
                            callback(file_count, data.total_size)
                    except Exception:
                        pass
            
            # Top largest files
            file_sizes.sort(key=lambda x: -x[1])
            data.top_largest = file_sizes[:20]
            
        except Exception:
            pass
        
        return data

    @classmethod
    def find_duplicates(cls, root_dir: str, callback: Callable = None) -> Dict[str, List[str]]:
        """Find duplicate files by hash"""
        hash_map: Dict[str, List[str]] = {}
        file_count = 0
        
        try:
            for dirpath, _, filenames in os.walk(root_dir):
                for fname in filenames:
                    filepath = os.path.join(dirpath, fname)
                    try:
                        # Only hash files < 100MB for speed
                        if os.path.getsize(filepath) > 100 * 1024 * 1024:
                            continue
                        
                        md5 = hashlib.md5()
                        with open(filepath, 'rb') as f:
                            while True:
                                data = f.read(1024 * 1024)
                                if not data:
                                    break
                                md5.update(data)
                        h = md5.hexdigest()
                        if h not in hash_map:
                            hash_map[h] = []
                        hash_map[h].append(filepath)
                        
                        file_count += 1
                        if callback and file_count % 50 == 0:
                            callback(file_count)
                    except Exception:
                        pass
        except Exception:
            pass
        
        # Only return actual duplicates
        return {h: paths for h, paths in hash_map.items() if len(paths) > 1}
