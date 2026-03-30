"""
VMFS6 On-Disk Structure Parsers
================================
Pure-Python binary parsers for VMware VMFS6 filesystem structures.
Parses: Volume Headers, File Descriptors (inodes), Resource Files (.sf), Journal (.jbc.sf)
"""

import os
import struct
import time
import uuid
import hashlib
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Tuple, BinaryIO


# ═══════════════════════════════════════════════════════════════════════════
#  Constants
# ═══════════════════════════════════════════════════════════════════════════

VMFS_MAGIC_V6         = 0x00000006  # VMFS version 6
VMFS_VOLUME_OFFSET    = 0x100000    # 1 MB offset for volume header
VMFS_BLOCK_SIZE_STD   = 1024 * 1024  # 1 MB standard block
VMFS_SUBBLOCK_SIZE    = 64 * 1024    # 64 KB sub-block (VMFS6)
VMFS_LFB_SIZE         = 512 * 1024 * 1024  # 512 MB large file block

VMFS_FD_TYPE_NONE     = 0
VMFS_FD_TYPE_FILE     = 1
VMFS_FD_TYPE_DIR      = 2
VMFS_FD_TYPE_SYMLINK  = 3
VMFS_FD_TYPE_METADATA = 4
VMFS_FD_TYPE_RDM      = 5
VMFS_FD_TYPE_SYSTEM   = 6

FD_TYPE_NAMES = {
    VMFS_FD_TYPE_NONE: "None/Deleted",
    VMFS_FD_TYPE_FILE: "Regular File",
    VMFS_FD_TYPE_DIR: "Directory",
    VMFS_FD_TYPE_SYMLINK: "Symbolic Link",
    VMFS_FD_TYPE_METADATA: "Metadata",
    VMFS_FD_TYPE_RDM: "Raw Device Map",
    VMFS_FD_TYPE_SYSTEM: "System Resource",
}

# Known VMFS6 system resource files
SYSTEM_RESOURCE_FILES = {
    ".fdc.sf":  ("File Descriptor Cache",    "Stores file descriptor / inode cache entries"),
    ".sbc.sf":  ("Space Bitmap Cache",       "Tracks allocated vs. free blocks on the volume"),
    ".fbb.sf":  ("File Block Bitmap",        "Bitmap of file block allocations"),
    ".pbc.sf":  ("Pointer Block Cache",      "Cache for block pointers used by large files"),
    ".jbc.sf":  ("Journal Block Cache",      "Transaction journal for metadata integrity"),
    ".vh.sf":   ("Volume Header",            "Backup/secondary volume header data"),
    ".pb2.sf":  ("Pointer Block Cache 2",    "Secondary pointer block cache"),
}


# ═══════════════════════════════════════════════════════════════════════════
#  Data Classes
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class VMFSVolumeInfo:
    """Parsed VMFS volume header / superblock"""
    raw_offset: int = 0
    magic: int = 0
    version: int = 0
    label: str = ""
    uuid: str = ""
    uuid_bytes: bytes = b""
    block_size: int = 0
    subblock_size: int = 0
    num_blocks: int = 0
    capacity_bytes: int = 0
    creation_time: float = 0.0
    creation_time_str: str = ""
    modification_time: float = 0.0
    modification_time_str: str = ""
    num_files: int = 0
    num_directories: int = 0
    lvm_uuid: str = ""
    feature_flags: int = 0
    journal_size: int = 0
    heartbeat_count: int = 0
    is_valid: bool = False
    raw_header: bytes = b""
    parse_errors: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()
                if k not in ("raw_header", "uuid_bytes")}


@dataclass
class VMFSFileDescriptorInfo:
    """Parsed VMFS file descriptor (inode)"""
    fd_offset: int = 0
    fd_index: int = 0
    fd_type: int = 0
    fd_type_name: str = ""
    file_size: int = 0
    allocated_blocks: int = 0
    block_list: List[int] = field(default_factory=list)
    uid: int = 0
    gid: int = 0
    mode: int = 0
    link_count: int = 0
    mtime: float = 0.0
    mtime_str: str = ""
    atime: float = 0.0
    atime_str: str = ""
    ctime: float = 0.0
    ctime_str: str = ""
    flags: int = 0
    name_hint: str = ""
    is_deleted: bool = False
    is_valid: bool = False
    raw_data: bytes = b""


@dataclass
class VMFSResourceFileInfo:
    """Analyzed VMFS system resource file"""
    filename: str = ""
    filepath: str = ""
    sf_type: str = ""
    description: str = ""
    file_size: int = 0
    block_count: int = 0
    magic_bytes: bytes = b""
    magic_hex: str = ""
    header_data: Dict = field(default_factory=dict)
    entry_count: int = 0
    utilization_pct: float = 0.0
    md5: str = ""
    sha256: str = ""
    entropy: float = 0.0
    analysis_notes: List[str] = field(default_factory=list)


@dataclass
class VMFSJournalEntry:
    """Parsed VMFS journal transaction"""
    transaction_id: int = 0
    timestamp: float = 0.0
    timestamp_str: str = ""
    operation_type: int = 0
    operation_name: str = ""
    target_block: int = 0
    data_length: int = 0
    host_uuid: str = ""
    status: str = ""
    raw_entry: bytes = b""


# ═══════════════════════════════════════════════════════════════════════════
#  VMFS Volume Header Parser
# ═══════════════════════════════════════════════════════════════════════════

class VMFSVolumeHeader:
    """
    Parse VMFS6 volume header (superblock) from a raw disk/image.
    
    The VMFS superblock is located at offset 0x100000 (1MB) on the partition.
    It contains critical filesystem metadata including:
    - Volume label, UUID
    - Block sizes and capacity
    - Creation/modification timestamps
    - Feature flags and journal configuration
    """

    HEADER_SCAN_OFFSETS = [
        0x100000,    # Standard VMFS superblock offset (1 MB)
        0x0,         # Start of partition
        0x200000,    # Alternative offset (2 MB)
        0x400,       # MBR area check
        0x1000,      # 4K offset
        0x10000,     # 64K offset
    ]
    
    VMFS_SIGNATURES = [
        b'\x0d\xd0\x01\xc0',   # VMFS magic
        b'VMFS',                # ASCII VMFS marker
        b'\xc0\x01\xd0\x0d',   # Reversed endian
        b'\x89\x52\x48\x42',   # Alternative VMFS6 signature
    ]

    @classmethod
    def parse_file(cls, filepath: str) -> VMFSVolumeInfo:
        """Parse VMFS volume header from a file/device"""
        info = VMFSVolumeInfo()
        try:
            file_size = os.path.getsize(filepath)
            with open(filepath, "rb") as f:
                # Try each known offset
                for offset in cls.HEADER_SCAN_OFFSETS:
                    if offset >= file_size:
                        continue
                    f.seek(offset)
                    header_data = f.read(4096)  # Read 4KB at each offset
                    if len(header_data) < 512:
                        continue
                    
                    result = cls._try_parse_header(header_data, offset)
                    if result.is_valid:
                        return result
                
                # Fallback: scan first 2MB for VMFS signatures
                f.seek(0)
                scan_data = f.read(min(file_size, 2 * 1024 * 1024))
                result = cls._scan_for_vmfs(scan_data)
                if result.is_valid:
                    return result
                    
                info.parse_errors.append("No VMFS signature found at standard offsets")
                # Still extract what we can from offset 0x100000
                if file_size > 0x100000 + 512:
                    f.seek(0x100000)
                    raw = f.read(4096)
                    info = cls._extract_fields_best_effort(raw, 0x100000)
                    
        except Exception as e:
            info.parse_errors.append(f"Read error: {e}")
        return info

    @classmethod
    def parse_bytes(cls, data: bytes, offset: int = 0) -> VMFSVolumeInfo:
        """Parse VMFS volume header from raw bytes"""
        return cls._try_parse_header(data, offset)

    @classmethod
    def _try_parse_header(cls, data: bytes, offset: int) -> VMFSVolumeInfo:
        info = VMFSVolumeInfo()
        info.raw_offset = offset
        info.raw_header = data[:min(len(data), 4096)]
        
        if len(data) < 512:
            info.parse_errors.append("Data too short for VMFS header")
            return info

        # Check for VMFS signatures
        has_sig = False
        for sig in cls.VMFS_SIGNATURES:
            idx = data[:64].find(sig)
            if idx != -1:
                has_sig = True
                break
        
        # Also check for version field patterns
        try:
            # Standard VMFS6 header layout (offsets relative to header start)
            magic = struct.unpack_from("<I", data, 0)[0]
            version = struct.unpack_from("<I", data, 4)[0]
            
            if magic in (0xC001D00D, 0x0DD001C0, 0x564D4653) or has_sig:
                info.magic = magic
                info.is_valid = True
            elif version == 6 or version == 5:
                info.magic = magic
                info.is_valid = True
            
            info.version = version
            
            # Extract UUID (16 bytes at offset 8)
            uuid_bytes = data[8:24]
            info.uuid_bytes = uuid_bytes
            try:
                info.uuid = str(uuid.UUID(bytes_le=uuid_bytes))
            except Exception:
                info.uuid = uuid_bytes.hex()
            
            # Label (128 bytes at offset 24)
            label_raw = data[24:152]
            info.label = label_raw.split(b'\x00')[0].decode('utf-8', errors='replace').strip()
            
            # Block size (4 bytes at offset 152)
            info.block_size = struct.unpack_from("<I", data, 152)[0]
            if info.block_size == 0:
                info.block_size = VMFS_BLOCK_SIZE_STD
                
            # Sub-block size
            info.subblock_size = struct.unpack_from("<I", data, 156)[0]
            if info.subblock_size == 0:
                info.subblock_size = VMFS_SUBBLOCK_SIZE
            
            # Number of blocks
            info.num_blocks = struct.unpack_from("<Q", data, 160)[0]
            
            # Capacity
            if info.num_blocks > 0 and info.block_size > 0:
                info.capacity_bytes = info.num_blocks * info.block_size
            
            # Timestamps
            ts1 = struct.unpack_from("<Q", data, 168)[0]
            ts2 = struct.unpack_from("<Q", data, 176)[0]
            
            # VMFS uses seconds since epoch
            if 0 < ts1 < 2000000000:
                info.creation_time = ts1
                info.creation_time_str = time.ctime(ts1)
            elif 0 < ts1 / 1e6 < 2000000000:  # microseconds
                info.creation_time = ts1 / 1e6
                info.creation_time_str = time.ctime(ts1 / 1e6)
                
            if 0 < ts2 < 2000000000:
                info.modification_time = ts2
                info.modification_time_str = time.ctime(ts2)
            elif 0 < ts2 / 1e6 < 2000000000:
                info.modification_time = ts2 / 1e6
                info.modification_time_str = time.ctime(ts2 / 1e6)
            
            # Feature flags
            if len(data) >= 200:
                info.feature_flags = struct.unpack_from("<I", data, 184)[0]
                info.journal_size = struct.unpack_from("<I", data, 188)[0]
            
            # LVM UUID
            if len(data) >= 232:
                lvm_bytes = data[200:216]
                try:
                    info.lvm_uuid = str(uuid.UUID(bytes_le=lvm_bytes))
                except:
                    info.lvm_uuid = lvm_bytes.hex()

        except Exception as e:
            info.parse_errors.append(f"Field parse error: {e}")
        
        return info

    @classmethod
    def _scan_for_vmfs(cls, data: bytes) -> VMFSVolumeInfo:
        """Scan raw data for VMFS signatures"""
        info = VMFSVolumeInfo()
        for sig in cls.VMFS_SIGNATURES:
            idx = data.find(sig)
            if idx != -1:
                # Try parsing from this offset
                result = cls._try_parse_header(data[idx:], idx)
                if result.is_valid:
                    return result
        return info

    @classmethod
    def _extract_fields_best_effort(cls, data: bytes, offset: int) -> VMFSVolumeInfo:
        """Best-effort field extraction even without valid signature"""
        info = VMFSVolumeInfo()
        info.raw_offset = offset
        info.raw_header = data[:min(len(data), 4096)]
        info.parse_errors.append("Best-effort parse (no confirmed VMFS signature)")
        
        try:
            info.magic = struct.unpack_from("<I", data, 0)[0]
            info.version = struct.unpack_from("<I", data, 4)[0]
            uuid_bytes = data[8:24]
            info.uuid = uuid_bytes.hex()
            label_raw = data[24:152]
            info.label = label_raw.split(b'\x00')[0].decode('utf-8', errors='replace').strip()
        except Exception as e:
            info.parse_errors.append(f"Best-effort error: {e}")
        
        return info


# ═══════════════════════════════════════════════════════════════════════════
#  VMFS File Descriptor (Inode) Parser
# ═══════════════════════════════════════════════════════════════════════════

class VMFSFileDescriptor:
    """
    Parse VMFS file descriptor entries (inodes).
    
    File descriptors contain:
    - Type (file, directory, symlink, etc.)
    - Size and allocation info
    - Timestamps (mtime, atime, ctime)
    - Block pointers
    - Permission/ownership data
    """
    
    FD_ENTRY_SIZE = 512  # Typical VMFS FD entry size
    
    @classmethod
    def parse_from_offset(cls, filepath: str, offset: int) -> VMFSFileDescriptorInfo:
        """Parse a single file descriptor at given offset"""
        fd = VMFSFileDescriptorInfo()
        fd.fd_offset = offset
        try:
            with open(filepath, "rb") as f:
                f.seek(offset)
                data = f.read(cls.FD_ENTRY_SIZE)
                return cls.parse_bytes(data, offset)
        except Exception:
            return fd

    @classmethod
    def parse_bytes(cls, data: bytes, offset: int = 0, index: int = 0) -> VMFSFileDescriptorInfo:
        """Parse a file descriptor from raw bytes"""
        fd = VMFSFileDescriptorInfo()
        fd.fd_offset = offset
        fd.fd_index = index
        fd.raw_data = data[:min(len(data), cls.FD_ENTRY_SIZE)]
        
        if len(data) < 64:
            return fd
            
        try:
            # Type field (first 4 bytes)
            fd.fd_type = struct.unpack_from("<I", data, 0)[0]
            fd.fd_type_name = FD_TYPE_NAMES.get(fd.fd_type, f"Unknown ({fd.fd_type})")
            
            # File size (8 bytes at offset 4)
            fd.file_size = struct.unpack_from("<Q", data, 4)[0]
            
            # Allocated blocks (4 bytes at offset 12)
            fd.allocated_blocks = struct.unpack_from("<I", data, 12)[0]
            
            # Timestamps (each 8 bytes)
            ts_m = struct.unpack_from("<Q", data, 16)[0]
            ts_a = struct.unpack_from("<Q", data, 24)[0]
            ts_c = struct.unpack_from("<Q", data, 32)[0]
            
            for ts_val, attr_name, attr_str in [
                (ts_m, 'mtime', 'mtime_str'),
                (ts_a, 'atime', 'atime_str'),
                (ts_c, 'ctime', 'ctime_str'),
            ]:
                if 0 < ts_val < 2e9:
                    setattr(fd, attr_name, ts_val)
                    setattr(fd, attr_str, time.ctime(ts_val))
                elif 0 < ts_val / 1e6 < 2e9:
                    setattr(fd, attr_name, ts_val / 1e6)
                    setattr(fd, attr_str, time.ctime(ts_val / 1e6))
            
            # UID/GID (4 bytes each at offset 40, 44)
            fd.uid = struct.unpack_from("<I", data, 40)[0]
            fd.gid = struct.unpack_from("<I", data, 44)[0]
            
            # Mode/permissions (4 bytes at offset 48)
            fd.mode = struct.unpack_from("<I", data, 48)[0]
            
            # Link count (4 bytes at offset 52)
            fd.link_count = struct.unpack_from("<I", data, 52)[0]
            
            # Flags (4 bytes at offset 56)
            fd.flags = struct.unpack_from("<I", data, 56)[0]
            
            # Block pointers start at offset 64
            if len(data) >= 128:
                for i in range(min(16, (len(data) - 64) // 4)):
                    bp = struct.unpack_from("<I", data, 64 + i * 4)[0]
                    if bp != 0:
                        fd.block_list.append(bp)
            
            # Detect deleted entries
            fd.is_deleted = (fd.fd_type == VMFS_FD_TYPE_NONE and 
                           (fd.file_size > 0 or fd.mtime > 0 or len(fd.block_list) > 0))
            
            fd.is_valid = fd.fd_type in FD_TYPE_NAMES
            
            # Try to extract name hint from remaining data
            if len(data) >= 256:
                name_area = data[128:256]
                parts = name_area.split(b'\x00')
                for part in parts:
                    try:
                        text = part.decode('utf-8', errors='strict')
                        if len(text) >= 2 and text.isprintable():
                            fd.name_hint = text
                            break
                    except:
                        continue
                        
        except Exception:
            pass
        
        return fd

    @classmethod
    def scan_descriptors(cls, filepath: str, start_offset: int = 0, 
                         count: int = 1000, callback=None) -> List[VMFSFileDescriptorInfo]:
        """Scan and parse multiple file descriptors"""
        results = []
        try:
            file_size = os.path.getsize(filepath)
            with open(filepath, "rb") as f:
                for i in range(count):
                    offset = start_offset + i * cls.FD_ENTRY_SIZE
                    if offset + cls.FD_ENTRY_SIZE > file_size:
                        break
                    f.seek(offset)
                    data = f.read(cls.FD_ENTRY_SIZE)
                    fd = cls.parse_bytes(data, offset, i)
                    if fd.is_valid or fd.is_deleted:
                        results.append(fd)
                    if callback and i % 100 == 0:
                        callback(i, count)
        except Exception:
            pass
        return results


# ═══════════════════════════════════════════════════════════════════════════
#  VMFS Resource File (.sf) Analyzer
# ═══════════════════════════════════════════════════════════════════════════

class VMFSResourceAnalyzer:
    """
    Analyze VMFS system resource files (.sf files).
    
    These special files store VMFS filesystem metadata:
    - .fdc.sf — File Descriptor Cache
    - .sbc.sf — Space Bitmap Cache
    - .fbb.sf — File Block Bitmap  
    - .pbc.sf — Pointer Block Cache
    - .jbc.sf — Journal Block Cache
    """

    @classmethod
    def analyze_file(cls, filepath: str) -> VMFSResourceFileInfo:
        """Analyze a single resource file"""
        info = VMFSResourceFileInfo()
        info.filepath = filepath
        info.filename = os.path.basename(filepath)
        
        # Identify resource type
        for suffix, (name, desc) in SYSTEM_RESOURCE_FILES.items():
            if info.filename.endswith(suffix):
                info.sf_type = name
                info.description = desc
                break
        else:
            info.sf_type = "Unknown Resource File"
            info.description = "Unrecognized .sf file type"
        
        try:
            info.file_size = os.path.getsize(filepath)
            info.block_count = (info.file_size + VMFS_BLOCK_SIZE_STD - 1) // VMFS_BLOCK_SIZE_STD
            
            # Read header and compute hashes
            md5 = hashlib.md5()
            sha256 = hashlib.sha256()
            byte_counts = [0] * 256
            total_bytes = 0
            
            with open(filepath, "rb") as f:
                # Read first 4KB for header analysis
                header = f.read(4096)
                info.magic_bytes = header[:16]
                info.magic_hex = header[:16].hex().upper()
                
                # Compute full-file hashes
                f.seek(0)
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    md5.update(chunk)
                    sha256.update(chunk)
                    for b in chunk:
                        byte_counts[b] += 1
                    total_bytes += len(chunk)
            
            info.md5 = md5.hexdigest()
            info.sha256 = sha256.hexdigest()
            
            # Calculate entropy
            if total_bytes > 0:
                import math
                entropy = 0.0
                for count in byte_counts:
                    if count > 0:
                        p = count / total_bytes
                        entropy -= p * math.log2(p)
                info.entropy = entropy
            
            # Type-specific analysis
            cls._analyze_by_type(info, header)
                
        except Exception as e:
            info.analysis_notes.append(f"Error: {e}")
        
        return info

    @classmethod
    def _analyze_by_type(cls, info: VMFSResourceFileInfo, header: bytes):
        """Perform type-specific analysis"""
        if "Bitmap" in info.sf_type or "sbc" in info.filename or "fbb" in info.filename:
            # Bitmap analysis
            total_bits = info.file_size * 8
            set_bits = sum(bin(b).count('1') for b in header[:min(len(header), 4096)])
            sample_total = min(len(header), 4096) * 8
            if sample_total > 0:
                info.utilization_pct = (set_bits / sample_total) * 100
                info.analysis_notes.append(f"Bitmap utilization (sampled): {info.utilization_pct:.1f}%")
                info.analysis_notes.append(f"Total addressable bits: {total_bits:,}")
                
                # Estimate blocks
                est_blocks = total_bits
                est_used = int(est_blocks * info.utilization_pct / 100)
                info.analysis_notes.append(f"Estimated blocks mapped: {est_blocks:,}")
                info.analysis_notes.append(f"Estimated blocks used: {est_used:,}")
                
        elif "File Descriptor" in info.sf_type or "fdc" in info.filename:
            # FD cache analysis
            fd_entry_size = 512  
            info.entry_count = info.file_size // fd_entry_size
            info.analysis_notes.append(f"Estimated FD entries: {info.entry_count:,}")
            info.analysis_notes.append(f"FD entry size: {fd_entry_size} bytes")
            
            # Count non-zero entries in first block
            non_zero = 0
            for i in range(min(info.entry_count, len(header) // fd_entry_size)):
                entry = header[i * fd_entry_size:(i+1) * fd_entry_size]
                if any(b != 0 for b in entry):
                    non_zero += 1
            info.analysis_notes.append(f"Active entries in first block: {non_zero}")
            
        elif "Journal" in info.sf_type or "jbc" in info.filename:
            info.analysis_notes.append("Journal file — contains transaction records")
            info.analysis_notes.append("Can be parsed for recent metadata operations")
            # Try to count journal entries
            if len(header) >= 64:
                # Journal header typically has entry count
                possible_count = struct.unpack_from("<I", header, 0)[0]
                if 0 < possible_count < 1000000:
                    info.entry_count = possible_count
                    info.analysis_notes.append(f"Journal entries (estimated): {possible_count}")
                    
        elif "Pointer" in info.sf_type or "pbc" in info.filename:
            ptr_size = 8  # 64-bit pointers
            info.entry_count = info.file_size // ptr_size
            non_zero = 0
            for i in range(min(info.entry_count, len(header) // ptr_size)):
                val = struct.unpack_from("<Q", header, i * ptr_size)[0]
                if val != 0:
                    non_zero += 1
            info.analysis_notes.append(f"Pointer entries (estimated): {info.entry_count:,}")
            info.analysis_notes.append(f"Active pointers in header: {non_zero}")

    @classmethod
    def scan_directory(cls, dirpath: str) -> List[VMFSResourceFileInfo]:
        """Scan a directory for all .sf resource files"""
        results = []
        try:
            for root, dirs, files in os.walk(dirpath):
                for fname in files:
                    if fname.endswith(".sf"):
                        full = os.path.join(root, fname)
                        results.append(cls.analyze_file(full))
        except Exception:
            pass
        return results


# ═══════════════════════════════════════════════════════════════════════════
#  VMFS Journal Parser
# ═══════════════════════════════════════════════════════════════════════════

JOURNAL_OP_NAMES = {
    0: "NOP",
    1: "COMMIT",
    2: "ALLOC_BLOCK",
    3: "FREE_BLOCK",
    4: "UPDATE_FD",
    5: "CREATE_FILE",
    6: "DELETE_FILE",
    7: "RENAME",
    8: "EXTEND_FILE",
    9: "TRUNCATE",
    10: "UPDATE_DIR",
    11: "SYNC",
    12: "LOCK_ACQUIRE",
    13: "LOCK_RELEASE",
}


class VMFSJournalParser:
    """
    Parse VMFS journal entries from .jbc.sf files.
    
    The journal records metadata transactions for crash recovery.
    Each entry contains: transaction ID, timestamp, operation type, target block.
    """
    
    JOURNAL_ENTRY_SIZE = 64  # Estimated journal entry size
    
    @classmethod
    def parse_journal(cls, filepath: str, max_entries: int = 5000) -> List[VMFSJournalEntry]:
        """Parse journal entries from a .jbc.sf file"""
        entries = []
        try:
            file_size = os.path.getsize(filepath)
            with open(filepath, "rb") as f:
                # Skip journal header (first 4KB typically)
                f.seek(4096)
                
                for i in range(max_entries):
                    data = f.read(cls.JOURNAL_ENTRY_SIZE)
                    if len(data) < cls.JOURNAL_ENTRY_SIZE:
                        break
                    
                    # Skip all-zero entries
                    if all(b == 0 for b in data):
                        continue
                    
                    entry = cls._parse_entry(data, i)
                    if entry.transaction_id > 0:
                        entries.append(entry)
                        
        except Exception:
            pass
        return entries

    @classmethod
    def _parse_entry(cls, data: bytes, index: int) -> VMFSJournalEntry:
        entry = VMFSJournalEntry()
        entry.raw_entry = data
        
        try:
            entry.transaction_id = struct.unpack_from("<Q", data, 0)[0]
            
            ts = struct.unpack_from("<Q", data, 8)[0]
            if 0 < ts < 2e9:
                entry.timestamp = ts
                entry.timestamp_str = time.ctime(ts)
            elif 0 < ts / 1e6 < 2e9:
                entry.timestamp = ts / 1e6
                entry.timestamp_str = time.ctime(ts / 1e6)
            
            entry.operation_type = struct.unpack_from("<I", data, 16)[0]
            entry.operation_name = JOURNAL_OP_NAMES.get(
                entry.operation_type, f"OP_{entry.operation_type}")
            
            entry.target_block = struct.unpack_from("<Q", data, 20)[0]
            entry.data_length = struct.unpack_from("<I", data, 28)[0]
            
            # Host UUID (16 bytes at offset 32)
            host_uuid = data[32:48]
            if any(b != 0 for b in host_uuid):
                try:
                    entry.host_uuid = str(uuid.UUID(bytes_le=host_uuid))
                except:
                    entry.host_uuid = host_uuid.hex()
            
            # Status byte
            status_byte = data[48] if len(data) > 48 else 0
            entry.status = {0: "PENDING", 1: "COMMITTED", 2: "ROLLED_BACK"}.get(
                status_byte, f"STATUS_{status_byte}")
                
        except Exception:
            pass
        
        return entry


# ═══════════════════════════════════════════════════════════════════════════
#  VMFS Deleted File Scanner
# ═══════════════════════════════════════════════════════════════════════════

class VMFSDeletedScanner:
    """
    Scan for deleted file entries in VMFS metadata.
    
    Deleted files in VMFS have their type field zeroed but may retain:
    - File size
    - Timestamps
    - Block pointers (if not yet reallocated)
    - Name hints in adjacent metadata
    """
    
    @classmethod
    def scan(cls, filepath: str, start_offset: int = 0,
             scan_size: int = 0, callback=None) -> List[VMFSFileDescriptorInfo]:
        """Scan for deleted file descriptors"""
        deleted = []
        fd_size = VMFSFileDescriptor.FD_ENTRY_SIZE
        
        try:
            file_size = os.path.getsize(filepath)
            if scan_size == 0:
                scan_size = min(file_size - start_offset, 100 * 1024 * 1024)  # 100MB max
            
            end_offset = min(start_offset + scan_size, file_size)
            total_entries = (end_offset - start_offset) // fd_size
            
            with open(filepath, "rb") as f:
                for i in range(total_entries):
                    offset = start_offset + i * fd_size
                    f.seek(offset)
                    data = f.read(fd_size)
                    
                    if len(data) < fd_size:
                        break
                    
                    # Quick check: type == 0 but not all zeros
                    fd_type = struct.unpack_from("<I", data, 0)[0]
                    if fd_type == 0 and any(b != 0 for b in data[4:64]):
                        fd = VMFSFileDescriptor.parse_bytes(data, offset, i)
                        if fd.is_deleted:
                            deleted.append(fd)
                    
                    if callback and i % 500 == 0:
                        callback(i, total_entries, len(deleted))
                        
        except Exception:
            pass
        
        return deleted
