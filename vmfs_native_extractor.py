"""
Native VMFS6 Block Extractor Engine
=====================================
Given a raw VMFS disk or image, this module parses the File Descriptor (.fdc.sf)
and directly reads the allocated physical blocks (Direct, Indirect, Double Indirect)
to assemble the file without requiring a Linux OS mount.
"""

import sys
import os
import struct
from typing import List, Tuple, BinaryIO
from vmfs_parsers import VMFSVolumeHeader, VMFSFileDescriptor


class VMFSNativeExtractor:
    """
    Directly extracts files from the physical blocks of an unmounted VMFS6 partition.
    """
    
    def __init__(self, disk_path: str):
        self.disk_path = disk_path
        self._f = None
        self.vol_info = None
        
        # Open in binary read mode
        if os.path.exists(disk_path):
            self._f = open(disk_path, "rb")
            self.vol_info = VMFSVolumeHeader.parse_file(disk_path)
        elif sys.platform == 'win32' and disk_path.startswith(r'\\.\PhysicalDrive'):
            self._f = open(disk_path, "rb")
            self.vol_info = VMFSVolumeHeader._parse_stream(self._f)
            
    def __del__(self):
        if self._f and not self._f.closed:
            self._f.close()

    def get_file_content_by_fd(self, fd: VMFSFileDescriptor, out_path: str, block_limit: int = 0) -> bool:
        """
        Reconstruct a file using its block list and write it to out_path.
        Returns True if successful.
        """
        if not self._f or not self.vol_info or not self.vol_info.is_valid:
            return False

        block_size = self.vol_info.block_size
        if block_size == 0:
            block_size = 1048576  # 1MB default

        # The superblock and data start are usually aligned.
        # In VMFS6, physical blocks are absolute byte offsets = (block_number * block_size)
        # Note: Depending on the volume geometry, `block_number` might be (LVM offset + VMFS base + extents).
        # For a single flat contiguous VMFS image/partition, block 0 is usually offset 0.
        
        try:
            with open(out_path, "wb") as fout:
                written = 0
                blocks_to_read = fd.block_list
                if block_limit > 0:
                    blocks_to_read = blocks_to_read[:block_limit]

                for block_addr in blocks_to_read:
                    # block_addr here is usually a physical byte offset in our simplified parser,
                    # or a block index. Assuming VMFSFileDescriptor returned absolute byte offsets:
                    if block_addr == 0:
                        # Sparse / unallocated block -> write zeroes
                        write_size = min(block_size, fd.file_size - written) if fd.file_size > 0 else block_size
                        fout.write(b'\x00' * write_size)
                        written += write_size
                        continue

                    # Read actual block
                    self._f.seek(block_addr)
                    
                    if fd.file_size > 0 and (written + block_size) > fd.file_size:
                        # Last block might be partial
                        chunk = self._f.read(fd.file_size - written)
                    else:
                        chunk = self._f.read(block_size)
                        
                    fout.write(chunk)
                    written += len(chunk)

            return True

        except Exception as e:
            print(f"[!] Error extracting file blocks natively: {e}")
            return False

    def get_resource_file_extents(self, sf_type: int) -> List[int]:
        """
        Get the extents for system files like .fdc.sf, .pbc.sf using the vol_info.
        """
        # Usually requires parsing the root resource directory (SF 1).
        return []
