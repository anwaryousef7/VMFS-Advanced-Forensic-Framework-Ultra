"""
VMDK Deep Analysis Engine
==========================
Complete VMDK format analysis: Descriptor parsing, Sparse extent headers,
Grain Directory/Table analysis, Snapshot chain reconstruction, integrity checks.
"""

import os
import struct
import re
import time
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Tuple


# ═══════════════════════════════════════════════════════════════════════════
#  Constants
# ═══════════════════════════════════════════════════════════════════════════

VMDK_SPARSE_MAGIC    = 0x564D444B  # "VMDK" in little-endian
VMDK_SPARSE_MAGIC_B  = b'KDMV'     # First 4 bytes of sparse extent
VMDK_HOSTED_SPARSE   = "monolithicSparse"
VMDK_HOSTED_FLAT     = "monolithicFlat"
VMDK_SPLIT_SPARSE    = "twoGbMaxExtentSparse"
VMDK_SPLIT_FLAT      = "twoGbMaxExtentFlat"
VMDK_VMFS_RAW        = "vmfsRaw"
VMDK_VMFS_SPARSE     = "vmfsSparse"
VMDK_VMFS_THIN       = "vmfsThin"
VMDK_SE_SPARSE       = "seSparse"
VMDK_STREAM_OPTIMIZED = "streamOptimized"
VMDK_FULL_DEVICE     = "fullDevice"
VMDK_PARTITION_DEVICE = "partitionedDevice"

CREATE_TYPE_DESCRIPTIONS = {
    VMDK_HOSTED_SPARSE:    "Single sparse file (growable, desktop)",
    VMDK_HOSTED_FLAT:      "Single pre-allocated flat file (desktop)",
    VMDK_SPLIT_SPARSE:     "Split sparse files, max 2GB each",
    VMDK_SPLIT_FLAT:       "Split flat files, max 2GB each",
    VMDK_VMFS_RAW:         "VMFS raw device mapping (RDM)",
    VMDK_VMFS_SPARSE:      "VMFS sparse (thick lazy zeroed)",
    VMDK_VMFS_THIN:        "VMFS thin provisioned",
    VMDK_SE_SPARSE:        "Space-efficient sparse (ESXi snapshots)",
    VMDK_STREAM_OPTIMIZED: "Stream-optimized (OVF/OVA export)",
    VMDK_FULL_DEVICE:      "Full physical device passthrough",
    VMDK_PARTITION_DEVICE: "Partitioned physical device",
}

ADAPTER_TYPES = {
    "ide":          "IDE (Legacy)",
    "buslogic":     "BusLogic SCSI",
    "lsilogic":     "LSI Logic SAS",
    "lsisas1068":   "LSI SAS 1068",
    "pvscsi":       "VMware Paravirtual SCSI",
    "sata":         "SATA",
    "nvme":         "NVMe",
}


# ═══════════════════════════════════════════════════════════════════════════
#  Data Classes
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class VMDKExtentInfo:
    """Single VMDK extent descriptor"""
    access: str = ""           # RW, RDONLY, NOACCESS
    size_sectors: int = 0
    size_bytes: int = 0
    extent_type: str = ""      # SPARSE, FLAT, ZERO, VMFS, VMFSSPARSE
    filename: str = ""
    offset_sectors: int = 0    # For flat extents

    def size_human(self) -> str:
        n = self.size_bytes
        for u in ("B", "KB", "MB", "GB", "TB"):
            if n < 1024: return f"{n:.1f} {u}"
            n /= 1024
        return f"{n:.1f} PB"


@dataclass
class VMDKDescriptorInfo:
    """Full parsed VMDK descriptor"""
    filepath: str = ""
    version: int = 0
    cid: str = ""
    parent_cid: str = ""
    create_type: str = ""
    create_type_desc: str = ""
    
    # Extents
    extents: List[VMDKExtentInfo] = field(default_factory=list)
    total_size_sectors: int = 0
    total_size_bytes: int = 0
    
    # Disk Database (ddb) entries
    ddb: Dict[str, str] = field(default_factory=dict)
    adapter_type: str = ""
    adapter_desc: str = ""
    virtual_hw_version: str = ""
    geometry_cylinders: int = 0
    geometry_heads: int = 0
    geometry_sectors: int = 0
    uuid: str = ""
    long_content_id: str = ""
    
    # Metadata
    encoding: str = ""
    parent_filename_hint: str = ""
    is_snapshot: bool = False
    is_thin: bool = False
    is_sesparse: bool = False
    
    # Raw content
    raw_text: str = ""
    parse_errors: List[str] = field(default_factory=list)


@dataclass
class VMDKSparseHeaderInfo:
    """Parsed sparse extent header (512 bytes)"""
    magic: int = 0
    magic_str: str = ""
    version: int = 0
    flags: int = 0
    capacity_sectors: int = 0
    capacity_bytes: int = 0
    grain_size_sectors: int = 0
    grain_size_bytes: int = 0
    descriptor_offset: int = 0
    descriptor_size: int = 0
    num_gtes_per_gt: int = 0
    rgd_offset: int = 0
    gd_offset: int = 0
    overhead_sectors: int = 0
    overhead_bytes: int = 0
    unclean_shutdown: bool = False
    single_end_line: str = ""
    non_end_line: str = ""
    double_end_line: str = ""
    compress_algorithm: int = 0
    compress_name: str = ""
    
    # Computed values
    total_grains: int = 0
    total_grain_tables: int = 0
    total_gd_entries: int = 0
    
    is_valid: bool = False
    raw_header: bytes = b""
    parse_errors: List[str] = field(default_factory=list)

    # Flag descriptions
    def get_flags_description(self) -> List[str]:
        descs = []
        if self.flags & 0x01: descs.append("Valid newline detection")
        if self.flags & 0x02: descs.append("Redundant grain table used")
        if self.flags & 0x04: descs.append("Zeroed-grain GTE enabled") 
        if self.flags & 0x10000: descs.append("Compressed grains")
        if self.flags & 0x20000: descs.append("Grain directory at end of file")
        return descs if descs else ["No flags set"]


@dataclass
class VMDKGrainStats:
    """Statistics from grain analysis"""
    total_grains: int = 0
    allocated_grains: int = 0
    sparse_grains: int = 0
    zero_grains: int = 0
    allocation_pct: float = 0.0
    fragmentation_score: float = 0.0
    actual_data_bytes: int = 0
    grain_size: int = 0
    grain_map: List[int] = field(default_factory=list)  # For heatmap


@dataclass
class VMDKSnapshotNode:
    """Node in VMDK snapshot chain"""
    filename: str = ""
    filepath: str = ""
    cid: str = ""
    parent_cid: str = ""
    create_type: str = ""
    is_base: bool = False
    is_orphan: bool = False
    children: List['VMDKSnapshotNode'] = field(default_factory=list)
    descriptor: Optional[VMDKDescriptorInfo] = None


@dataclass
class VMDKIntegrityResult:
    """Result of VMDK integrity check"""
    is_valid: bool = True
    checks_passed: int = 0
    checks_failed: int = 0
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    details: List[Tuple[str, bool, str]] = field(default_factory=list)  # (check_name, passed, detail)


# ═══════════════════════════════════════════════════════════════════════════
#  VMDK Descriptor Parser
# ═══════════════════════════════════════════════════════════════════════════

class VMDKDescriptorParser:
    """
    Parse VMDK text descriptor files.
    
    A VMDK descriptor is a text file containing:
    - Header: version, CID, parentCID, createType
    - Extent descriptions: access, size, type, filename
    - Disk Database (ddb): hardware version, adapter, geometry, UUID
    """

    EXTENT_PATTERN = re.compile(
        r'^(RW|RDONLY|NOACCESS)\s+(\d+)\s+'
        r'(SPARSE|FLAT|ZERO|VMFS|VMFSSPARSE|VMFSRDM|VMFSRAW|SESPARSE)\s+'
        r'"?([^"]+)"?'
        r'(?:\s+(\d+))?',
        re.MULTILINE
    )

    @classmethod
    def parse_file(cls, filepath: str) -> VMDKDescriptorInfo:
        """Parse a VMDK descriptor file"""
        info = VMDKDescriptorInfo()
        info.filepath = filepath
        
        try:
            with open(filepath, 'r', errors='replace') as f:
                text = f.read(65536)  # Descriptors are always small
            info.raw_text = text
            return cls.parse_text(text, info)
        except Exception as e:
            info.parse_errors.append(f"Read error: {e}")
            return info

    @classmethod
    def parse_text(cls, text: str, info: VMDKDescriptorInfo = None) -> VMDKDescriptorInfo:
        """Parse VMDK descriptor from text content"""
        if info is None:
            info = VMDKDescriptorInfo()
        info.raw_text = text
        
        try:
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                # Key=value pairs
                if '=' in line and not line.startswith('ddb.'):
                    key, _, val = line.partition('=')
                    key = key.strip()
                    val = val.strip().strip('"')
                    
                    if key == 'version':
                        try: info.version = int(val)
                        except: pass
                    elif key == 'CID':
                        info.cid = val
                    elif key == 'parentCID':
                        info.parent_cid = val
                    elif key == 'createType':
                        info.create_type = val
                        info.create_type_desc = CREATE_TYPE_DESCRIPTIONS.get(val, f"Unknown: {val}")
                    elif key == 'parentFileNameHint':
                        info.parent_filename_hint = val
                    elif key == 'encoding':
                        info.encoding = val
                
                # Disk Database entries
                elif line.startswith('ddb.'):
                    key, _, val = line.partition('=')
                    key = key.strip()
                    val = val.strip().strip('"')
                    info.ddb[key] = val
            
            # Parse extents
            for match in cls.EXTENT_PATTERN.finditer(text):
                ext = VMDKExtentInfo()
                ext.access = match.group(1)
                ext.size_sectors = int(match.group(2))
                ext.size_bytes = ext.size_sectors * 512
                ext.extent_type = match.group(3)
                ext.filename = match.group(4).strip()
                if match.group(5):
                    ext.offset_sectors = int(match.group(5))
                info.extents.append(ext)
            
            # Calculate totals
            info.total_size_sectors = sum(e.size_sectors for e in info.extents)
            info.total_size_bytes = info.total_size_sectors * 512
            
            # Extract DDB fields
            info.adapter_type = info.ddb.get('ddb.adapterType', '')
            info.adapter_desc = ADAPTER_TYPES.get(info.adapter_type, info.adapter_type)
            info.virtual_hw_version = info.ddb.get('ddb.virtualHWVersion', '')
            info.uuid = info.ddb.get('ddb.uuid', '')
            info.long_content_id = info.ddb.get('ddb.longContentID', '')
            
            try:
                info.geometry_cylinders = int(info.ddb.get('ddb.geometry.cylinders', 0))
                info.geometry_heads = int(info.ddb.get('ddb.geometry.heads', 0))
                info.geometry_sectors = int(info.ddb.get('ddb.geometry.sectors', 0))
            except: pass
            
            # Detect snapshot/thin
            info.is_snapshot = info.parent_cid not in ('', 'ffffffff', None)
            info.is_thin = 'thin' in info.create_type.lower() if info.create_type else False
            info.is_sesparse = 'sesparse' in info.create_type.lower() if info.create_type else False
            
        except Exception as e:
            info.parse_errors.append(f"Parse error: {e}")
        
        return info

    @classmethod
    def extract_from_sparse(cls, filepath: str) -> Optional[VMDKDescriptorInfo]:
        """Extract embedded descriptor from a sparse VMDK extent"""
        try:
            with open(filepath, 'rb') as f:
                header = f.read(512)
                if len(header) < 512:
                    return None
                
                magic = header[:4]
                if magic not in (b'KDMV', b'VMDK'):
                    return None
                
                # Descriptor offset and size
                desc_offset = struct.unpack_from("<Q", header, 28)[0]  # in sectors
                desc_size = struct.unpack_from("<Q", header, 36)[0]    # in sectors
                
                if desc_offset > 0 and desc_size > 0:
                    f.seek(desc_offset * 512)
                    desc_data = f.read(desc_size * 512)
                    text = desc_data.decode('utf-8', errors='replace').rstrip('\x00')
                    if 'createType' in text or 'CID' in text:
                        info = cls.parse_text(text)
                        info.filepath = filepath
                        return info
        except Exception:
            pass
        return None


# ═══════════════════════════════════════════════════════════════════════════
#  VMDK Sparse Extent Header Parser
# ═══════════════════════════════════════════════════════════════════════════

class VMDKSparseHeader:
    """
    Parse the binary header of a VMDK sparse extent file.
    
    The header is 512 bytes and contains:
    - Magic number "KDMV"
    - Version (1-3)
    - Capacity, grain size
    - Grain Directory and Table offsets
    - Compression algorithm
    - Various flags
    """

    @classmethod
    def parse_file(cls, filepath: str) -> VMDKSparseHeaderInfo:
        """Parse sparse header from file"""
        info = VMDKSparseHeaderInfo()
        try:
            with open(filepath, "rb") as f:
                data = f.read(512)
            return cls.parse_bytes(data)
        except Exception as e:
            info.parse_errors.append(f"Read error: {e}")
            return info

    @classmethod
    def parse_bytes(cls, data: bytes) -> VMDKSparseHeaderInfo:
        """Parse sparse header from raw bytes"""
        info = VMDKSparseHeaderInfo()
        info.raw_header = data[:512]
        
        if len(data) < 512:
            info.parse_errors.append("Data too short for sparse header (need 512 bytes)")
            return info
        
        try:
            # Magic (4 bytes) - "KDMV" = 0x564D444B
            info.magic = struct.unpack_from("<I", data, 0)[0]
            info.magic_str = data[:4].decode('ascii', errors='replace')
            
            if data[:4] not in (b'KDMV', b'VMDK'):
                info.parse_errors.append(f"Invalid magic: {data[:4].hex()} (expected KDMV)")
                return info
            
            info.is_valid = True
            
            # Version (4 bytes)
            info.version = struct.unpack_from("<I", data, 4)[0]
            
            # Flags (4 bytes)
            info.flags = struct.unpack_from("<I", data, 8)[0]
            
            # Capacity in sectors (8 bytes)
            info.capacity_sectors = struct.unpack_from("<Q", data, 12)[0]
            info.capacity_bytes = info.capacity_sectors * 512
            
            # Grain size in sectors (8 bytes)
            info.grain_size_sectors = struct.unpack_from("<Q", data, 20)[0]
            info.grain_size_bytes = info.grain_size_sectors * 512
            
            # Descriptor offset and size (8+8 bytes)
            info.descriptor_offset = struct.unpack_from("<Q", data, 28)[0]
            info.descriptor_size = struct.unpack_from("<Q", data, 36)[0]
            
            # Number of GTEs per GT (4 bytes)
            info.num_gtes_per_gt = struct.unpack_from("<I", data, 44)[0]
            
            # RGD offset (8 bytes) — redundant grain directory
            info.rgd_offset = struct.unpack_from("<Q", data, 48)[0]
            
            # GD offset (8 bytes) — primary grain directory
            info.gd_offset = struct.unpack_from("<Q", data, 56)[0]
            
            # Overhead (8 bytes) — grain data starts after this many sectors
            info.overhead_sectors = struct.unpack_from("<Q", data, 64)[0]
            info.overhead_bytes = info.overhead_sectors * 512
            
            # Unclean shutdown (1 byte)
            info.unclean_shutdown = (data[72] != 0)
            
            # Newline detection characters (4 bytes)
            info.single_end_line = repr(data[73:74])
            info.non_end_line = repr(data[74:75])
            info.double_end_line = repr(data[75:77])
            
            # Compress algorithm (2 bytes at offset 77)
            info.compress_algorithm = struct.unpack_from("<H", data, 77)[0]
            info.compress_name = {0: "None", 1: "Deflate", 2: "LZMA"}.get(
                info.compress_algorithm, f"Unknown ({info.compress_algorithm})")
            
            # Computed values
            if info.grain_size_sectors > 0:
                info.total_grains = info.capacity_sectors // info.grain_size_sectors
                if info.num_gtes_per_gt > 0:
                    info.total_grain_tables = (info.total_grains + info.num_gtes_per_gt - 1) // info.num_gtes_per_gt
                    info.total_gd_entries = info.total_grain_tables
                    
        except Exception as e:
            info.parse_errors.append(f"Parse error: {e}")
        
        return info


# ═══════════════════════════════════════════════════════════════════════════
#  VMDK Grain Analyzer
# ═══════════════════════════════════════════════════════════════════════════

class VMDKGrainAnalyzer:
    """
    Analyze grain allocation in sparse VMDK extents.
    
    Walks the Grain Directory → Grain Tables to build
    an allocation map and compute fragmentation metrics.
    """

    @classmethod
    def analyze(cls, filepath: str, header: VMDKSparseHeaderInfo = None,
                callback=None) -> VMDKGrainStats:
        """Full grain analysis of a sparse extent"""
        stats = VMDKGrainStats()
        
        if header is None:
            header = VMDKSparseHeader.parse_file(filepath)
        
        if not header.is_valid:
            return stats
        
        stats.grain_size = header.grain_size_bytes
        stats.total_grains = header.total_grains
        
        try:
            with open(filepath, "rb") as f:
                # Read Grain Directory
                gd_offset_bytes = header.gd_offset * 512
                f.seek(gd_offset_bytes)
                
                gd_entries = header.total_gd_entries
                gd_data = f.read(gd_entries * 4)
                
                if len(gd_data) < gd_entries * 4:
                    return stats
                
                allocated = 0
                sparse = 0
                last_grain_sector = 0
                out_of_order = 0
                
                grain_map = []
                
                for gd_idx in range(gd_entries):
                    gt_offset_sectors = struct.unpack_from("<I", gd_data, gd_idx * 4)[0]
                    
                    if gt_offset_sectors == 0:
                        # Entire GT is unallocated
                        sparse += header.num_gtes_per_gt
                        grain_map.extend([0] * header.num_gtes_per_gt)
                        continue
                    
                    # Read Grain Table
                    f.seek(gt_offset_sectors * 512)
                    gt_data = f.read(header.num_gtes_per_gt * 4)
                    
                    for gte_idx in range(min(header.num_gtes_per_gt, len(gt_data) // 4)):
                        grain_sector = struct.unpack_from("<I", gt_data, gte_idx * 4)[0]
                        
                        if grain_sector == 0:
                            sparse += 1
                            grain_map.append(0)
                        elif grain_sector == 1:
                            # Zeroed grain (VMDK flag)
                            sparse += 1
                            grain_map.append(0)
                        else:
                            allocated += 1
                            grain_map.append(1)
                            
                            # Check for fragmentation
                            if last_grain_sector > 0 and grain_sector < last_grain_sector:
                                out_of_order += 1
                            last_grain_sector = grain_sector
                    
                    if callback and gd_idx % 100 == 0:
                        callback(gd_idx, gd_entries)
                
                stats.allocated_grains = allocated
                stats.sparse_grains = sparse
                stats.actual_data_bytes = allocated * header.grain_size_bytes
                
                if stats.total_grains > 0:
                    stats.allocation_pct = (allocated / stats.total_grains) * 100
                    if allocated > 1:
                        stats.fragmentation_score = (out_of_order / allocated) * 100
                
                # Downsample grain map for visualization (max 4096 entries)
                if len(grain_map) > 4096:
                    step = len(grain_map) // 4096
                    stats.grain_map = [
                        1 if any(grain_map[i:i+step]) else 0
                        for i in range(0, len(grain_map), step)
                    ][:4096]
                else:
                    stats.grain_map = grain_map
                    
        except Exception:
            pass
        
        return stats


# ═══════════════════════════════════════════════════════════════════════════
#  VMDK Snapshot Chain Reconstructor
# ═══════════════════════════════════════════════════════════════════════════

class VMDKSnapshotChain:
    """
    Reconstruct snapshot chains from VMDK files in a directory.
    
    Builds parent→child relationships using CID/parentCID links.
    Detects orphaned snapshots and broken chains.
    """

    @classmethod
    def build_chain(cls, directory: str) -> Tuple[List[VMDKSnapshotNode], List[str]]:
        """Build snapshot chains from all VMDKs in directory"""
        nodes = {}
        warnings = []
        
        # First pass: collect all descriptors
        for root, _, files in os.walk(directory):
            for fname in files:
                if not fname.endswith('.vmdk'):
                    continue
                if fname.endswith(('-flat.vmdk', '-sesparse.vmdk', '-delta.vmdk')):
                    continue  # Skip extent files
                
                filepath = os.path.join(root, fname)
                desc = VMDKDescriptorParser.parse_file(filepath)
                
                # If not a text descriptor, try extracting from sparse
                if not desc.cid and not desc.create_type:
                    desc2 = VMDKDescriptorParser.extract_from_sparse(filepath)
                    if desc2:
                        desc = desc2
                
                if desc.cid:
                    node = VMDKSnapshotNode()
                    node.filename = fname
                    node.filepath = filepath
                    node.cid = desc.cid.lower()
                    node.parent_cid = desc.parent_cid.lower() if desc.parent_cid else "ffffffff"
                    node.create_type = desc.create_type
                    node.is_base = (node.parent_cid == "ffffffff")
                    node.descriptor = desc
                    nodes[node.cid] = node
        
        # Second pass: build relationships
        roots = []
        for cid, node in nodes.items():
            if node.is_base:
                roots.append(node)
            elif node.parent_cid in nodes:
                nodes[node.parent_cid].children.append(node)
            else:
                node.is_orphan = True
                warnings.append(f"Orphan snapshot: {node.filename} (parent CID {node.parent_cid} not found)")
                roots.append(node)
        
        return roots, warnings

    @classmethod
    def chain_to_list(cls, roots: List[VMDKSnapshotNode]) -> List[Tuple[int, VMDKSnapshotNode]]:
        """Flatten chain tree to list with depth info"""
        result = []
        def walk(node, depth=0):
            result.append((depth, node))
            for child in sorted(node.children, key=lambda n: n.filename):
                walk(child, depth + 1)
        for root in roots:
            walk(root)
        return result


# ═══════════════════════════════════════════════════════════════════════════
#  VMDK Integrity Checker
# ═══════════════════════════════════════════════════════════════════════════

class VMDKIntegrityCheck:
    """
    Verify VMDK descriptor and extent integrity.
    
    Checks:
    - Descriptor syntax validity
    - Extent files exist
    - CID chain consistency
    - Flat file size matches descriptor
    - Sparse header validity
    """

    @classmethod
    def check(cls, filepath: str) -> VMDKIntegrityResult:
        """Run all integrity checks on a VMDK"""
        result = VMDKIntegrityResult()
        base_dir = os.path.dirname(filepath)
        
        # 1. Parse descriptor
        desc = VMDKDescriptorParser.parse_file(filepath)
        if desc.parse_errors:
            for err in desc.parse_errors:
                cls._fail(result, "Descriptor Parse", err)
        else:
            cls._pass(result, "Descriptor Parse", "Descriptor parsed successfully")
        
        # 2. Check required fields
        if desc.cid:
            cls._pass(result, "CID Present", f"CID = {desc.cid}")
        else:
            cls._fail(result, "CID Present", "No CID found in descriptor")
        
        if desc.create_type:
            cls._pass(result, "createType Present", f"Type = {desc.create_type}")
        else:
            cls._fail(result, "createType Present", "No createType found")
        
        # 3. Check extent files
        for ext in desc.extents:
            ext_path = os.path.join(base_dir, ext.filename)
            if os.path.exists(ext_path):
                actual_size = os.path.getsize(ext_path)
                if ext.extent_type == "FLAT":
                    expected = ext.size_bytes
                    if abs(actual_size - expected) < 512:
                        cls._pass(result, f"Extent '{ext.filename}'", 
                                f"Size matches: {actual_size:,} bytes")
                    else:
                        cls._fail(result, f"Extent '{ext.filename}'",
                                f"Size mismatch: expected {expected:,}, got {actual_size:,}")
                else:
                    cls._pass(result, f"Extent '{ext.filename}'",
                            f"Exists, size = {actual_size:,} bytes")
                    
                    # For sparse extents, validate header
                    if ext.extent_type in ("SPARSE", "VMFSSPARSE", "SESPARSE"):
                        header = VMDKSparseHeader.parse_file(ext_path)
                        if header.is_valid:
                            cls._pass(result, f"Sparse Header '{ext.filename}'",
                                    f"Valid, version={header.version}")
                        else:
                            cls._fail(result, f"Sparse Header '{ext.filename}'",
                                    "Invalid sparse header")
            else:
                cls._fail(result, f"Extent '{ext.filename}'", "File not found")
        
        # 4. Snapshot chain check
        if desc.is_snapshot:
            parent_hint = desc.parent_filename_hint
            if parent_hint:
                parent_path = os.path.join(base_dir, parent_hint)
                if os.path.exists(parent_path):
                    cls._pass(result, "Parent VMDK", f"Found: {parent_hint}")
                else:
                    cls._fail(result, "Parent VMDK", f"Not found: {parent_hint}")
            else:
                result.warnings.append("Snapshot detected but no parentFileNameHint")
        
        # 5. Geometry check
        if desc.geometry_cylinders > 0 and desc.geometry_heads > 0 and desc.geometry_sectors > 0:
            geo_size = desc.geometry_cylinders * desc.geometry_heads * desc.geometry_sectors * 512
            if desc.total_size_bytes > 0:
                diff_pct = abs(geo_size - desc.total_size_bytes) / desc.total_size_bytes * 100
                if diff_pct < 5:
                    cls._pass(result, "Geometry Check", f"CHS matches capacity (±{diff_pct:.1f}%)")
                else:
                    result.warnings.append(f"CHS geometry differs from capacity by {diff_pct:.1f}%")
        
        result.is_valid = result.checks_failed == 0
        return result

    @staticmethod
    def _pass(result: VMDKIntegrityResult, name: str, detail: str):
        result.checks_passed += 1
        result.details.append((name, True, detail))

    @staticmethod
    def _fail(result: VMDKIntegrityResult, name: str, detail: str):
        result.checks_failed += 1
        result.issues.append(f"{name}: {detail}")
        result.details.append((name, False, detail))


# ═══════════════════════════════════════════════════════════════════════════
#  Sample VMDK Descriptor (for testing/demo)
# ═══════════════════════════════════════════════════════════════════════════

SAMPLE_VMDK_DESCRIPTOR = '''# Disk DescriptorFile
version=1
CID=a1b2c3d4
parentCID=ffffffff
createType="vmfsThin"

# Extent description
RW 167772160 VMFS "test-vm-flat.vmdk"

# The Disk Data Base
#DDB

ddb.virtualHWVersion = "19"
ddb.geometry.cylinders = "10443"
ddb.geometry.heads = "255"
ddb.geometry.sectors = "63"
ddb.adapterType = "lsilogic"
ddb.uuid = "60 00 C2 93 9f 5e 1a 2b-47 d3 ae 5c 13 f7 40 b8"
ddb.longContentID = "a1b2c3d4e5f6a7b8c9d0e1f2"
ddb.thinProvisioned = "1"
'''

def get_sample_descriptor() -> str:
    """Return sample VMDK descriptor for testing"""
    return SAMPLE_VMDK_DESCRIPTOR
