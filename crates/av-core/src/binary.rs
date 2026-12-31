//! Layer 3 zero-trust structural binary inspection (`ELF` and `PE`) using `goblin`.
//!
//! All parsing is defensive and strictly non-panicking: corrupted, truncated, or
//! crafted binaries with maliciously inflated `virtual_size` fields are inspected
//! via bounds-checked slicing and never trigger panics or unbounded allocations.

use goblin::elf::Elf;
use goblin::elf::program_header::{PF_R, PF_W, PF_X, PT_GNU_STACK, PT_LOAD};
use goblin::elf::section_header::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
use goblin::pe::PE;
use goblin::pe::section_table::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use serde::{Deserialize, Serialize};

use crate::hashing::shannon_entropy;

/// Shannon entropy threshold above which an executable/code section is flagged as
/// potentially packed or encrypted (mandated by Aegis Section 4: `> 7.4`).
pub const HIGH_CODE_ENTROPY_THRESHOLD: f64 = 7.4;

/// Minimum raw section byte length before applying the high-entropy code heuristic
/// to avoid statistical false positives on tiny stub sections.
const MIN_SECTION_ENTROPY_BYTES: usize = 256;

/// Known packer or obfuscator section names commonly observed in packed executables.
const PACKER_SECTION_NAMES: &[&str] = &[
    "upx0", "upx1", "upx2", ".upx0", ".upx1", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1",
    ".vmp2", ".enigma1", ".enigma2", ".petite", ".mpress1", ".mpress2", ".nsp0", ".nsp1",
];

/// High-risk Windows PE imports frequently abused for remote process injection or evasion.
const SUSPICIOUS_PE_IMPORTS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "QueueUserAPC",
    "SetThreadContext",
    "VirtualProtectEx",
    "RtlCreateUserThread",
];

/// High-risk Linux ELF dynamic symbols associated with process injection or fileless execution.
const SUSPICIOUS_ELF_SYMBOLS: &[&str] = &["ptrace", "memfd_create", "process_vm_writev"];

/// Recognized executable container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BinaryFormat {
    /// 32-bit Executable and Linkable Format (Linux/Unix).
    Elf32,
    /// 64-bit Executable and Linkable Format (Linux/Unix).
    Elf64,
    /// 32-bit Portable Executable (Windows PE32).
    Pe32,
    /// 64-bit Portable Executable (Windows PE32+).
    Pe64,
    /// Non-executable or unrecognized/malformed container.
    Unknown,
}

/// Categories of structural anomalies discovered during binary inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryAnomalyKind {
    /// Executable section simultaneously marked Writable and Executable (`W+X`).
    WritableExecutableSection,
    /// ELF loadable segment (`PT_LOAD`) simultaneously marked Writable and Executable (`W+X`).
    WritableExecutableSegment,
    /// ELF `PT_GNU_STACK` program header requests an executable stack (`PF_X`).
    ExecutableStack,
    /// Executable/code section has Shannon entropy strictly above [`HIGH_CODE_ENTROPY_THRESHOLD`].
    HighEntropyCodeSection,
    /// Section name matches a known packer or crypter signature (e.g., UPX, VMProtect, Themida).
    SuspiciousPackerSection,
    /// Binary imports APIs commonly used for process injection or fileless execution.
    SuspiciousImport,
    /// File starts with executable magic bytes (`\x7fELF` or `MZ`+`PE`) but failed structural parsing.
    MalformedHeader,
    /// Section file offset and raw size reference bytes beyond the end of the file.
    SectionOutOfBounds,
}

/// A single weighted structural anomaly detected within an executable binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryAnomaly {
    /// Classification of the anomaly.
    pub kind: BinaryAnomalyKind,
    /// Human-readable technical explanation of the anomaly.
    pub detail: String,
    /// Heuristic risk weight contributed to Layer 4 scoring.
    pub severity_weight: u32,
}

/// Summary metadata for an individual ELF or PE section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionSummary {
    /// Section name (or `<unnamed>` / `<invalid>` if missing or non-UTF-8).
    pub name: String,
    /// File offset in bytes.
    pub offset: u64,
    /// Raw on-disk size in bytes.
    pub size: u64,
    /// Whether the section is readable/allocated.
    pub readable: bool,
    /// Whether the section is writable (`W`).
    pub writable: bool,
    /// Whether the section is executable (`X`).
    pub executable: bool,
    /// Shannon entropy of the raw on-disk section bytes (`0.0` if empty or out of bounds).
    pub entropy: f64,
}

/// Complete structural inspection report produced by Layer 3 binary analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryReport {
    /// Detected executable format.
    pub format: BinaryFormat,
    /// Parsed section summaries with permissions and per-section entropy.
    pub sections: Vec<SectionSummary>,
    /// Distinct suspicious imported APIs / dynamic symbols observed.
    pub suspicious_imports: Vec<String>,
    /// All structural anomalies detected.
    pub anomalies: Vec<BinaryAnomaly>,
    /// `true` if the file claimed executable magic bytes but had a malformed or truncated header.
    pub is_malformed: bool,
}

impl BinaryReport {
    /// Creates an empty report for non-binary files.
    fn unknown() -> Self {
        Self {
            format: BinaryFormat::Unknown,
            sections: Vec::new(),
            suspicious_imports: Vec::new(),
            anomalies: Vec::new(),
            is_malformed: false,
        }
    }

    /// Returns `true` if this report carries either a recognized executable format or malformed executable headers.
    ///
    /// Complexity: $O(1)$ time and space.
    pub const fn is_relevant(&self) -> bool {
        !matches!(self.format, BinaryFormat::Unknown) || self.is_malformed
    }
}

/// Inspects an arbitrary byte buffer for `ELF` or `PE` executable structures without panicking.
///
/// Behavior:
/// - Non-executable files return [`BinaryFormat::Unknown`] with `is_malformed == false`.
/// - Valid `ELF` and `PE` binaries are inspected for `W+X` sections/segments, executable stack,
///   code section Shannon entropy > `7.4`, packer section names, out-of-bounds sections, and
///   high-risk injection imports.
/// - Corrupted or truncated `ELF`/`PE` headers are captured safely as [`BinaryAnomalyKind::MalformedHeader`].
///
/// Complexity: $O(|data|)$ time (bounded by section entropy computation and `goblin` parsing)
/// and $O(S + I)$ auxiliary space where $S$ is section count and $I$ is suspicious import count.
pub fn inspect_binary(data: &[u8]) -> BinaryReport {
    if data.starts_with(b"\x7fELF") {
        return inspect_elf(data);
    }

    if data.starts_with(b"MZ") {
        return inspect_pe(data);
    }

    BinaryReport::unknown()
}

/// Safely slices `data[offset..offset + size]` using checked integer arithmetic so
/// attacker-controlled headers can never cause integer overflow or panics.
fn safe_slice(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    data.get(start..end)
}

fn is_packer_section_name(name: &str) -> bool {
    let lowered = name.trim().to_ascii_lowercase();
    PACKER_SECTION_NAMES.contains(&lowered.as_str())
}

fn inspect_elf(data: &[u8]) -> BinaryReport {
    let elf = match Elf::parse(data) {
        Ok(elf) => elf,
        Err(err) => {
            return BinaryReport {
                format: BinaryFormat::Unknown,
                sections: Vec::new(),
                suspicious_imports: Vec::new(),
                anomalies: vec![BinaryAnomaly {
                    kind: BinaryAnomalyKind::MalformedHeader,
                    detail: format!("malformed or truncated ELF binary: {err}"),
                    severity_weight: 35,
                }],
                is_malformed: true,
            };
        }
    };

    let format = if elf.is_64 {
        BinaryFormat::Elf64
    } else {
        BinaryFormat::Elf32
    };

    let mut sections = Vec::with_capacity(elf.section_headers.len());
    let mut anomalies = Vec::new();
    let mut suspicious_imports = Vec::new();

    for sh in &elf.section_headers {
        let name = elf
            .shdr_strtab
            .get_at(sh.sh_name)
            .filter(|n| !n.is_empty())
            .unwrap_or("<unnamed>")
            .to_string();

        let readable = (sh.sh_flags & u64::from(SHF_ALLOC)) != 0;
        let writable = (sh.sh_flags & u64::from(SHF_WRITE)) != 0;
        let executable = (sh.sh_flags & u64::from(SHF_EXECINSTR)) != 0;

        let entropy = if sh.sh_type == SHT_NOBITS || sh.sh_size == 0 {
            0.0
        } else if let Some(slice) = safe_slice(data, sh.sh_offset, sh.sh_size) {
            shannon_entropy(slice)
        } else {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::SectionOutOfBounds,
                detail: format!(
                    "ELF section '{name}' (offset=0x{:x}, size={}) exceeds file size ({})",
                    sh.sh_offset,
                    sh.sh_size,
                    data.len()
                ),
                severity_weight: 25,
            });
            0.0
        };

        if writable && executable {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::WritableExecutableSection,
                detail: format!("ELF section '{name}' has simultaneous W+X permissions"),
                severity_weight: 45,
            });
        }

        if executable
            && sh.sh_size >= MIN_SECTION_ENTROPY_BYTES as u64
            && entropy > HIGH_CODE_ENTROPY_THRESHOLD
        {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::HighEntropyCodeSection,
                detail: format!(
                    "ELF executable section '{name}' has high entropy ({entropy:.2} > {HIGH_CODE_ENTROPY_THRESHOLD:.1})"
                ),
                severity_weight: 30,
            });
        }

        if is_packer_section_name(&name) {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::SuspiciousPackerSection,
                detail: format!("ELF section '{name}' matches known packer signature"),
                severity_weight: 25,
            });
        }

        sections.push(SectionSummary {
            name,
            offset: sh.sh_offset,
            size: sh.sh_size,
            readable,
            writable,
            executable,
            entropy,
        });
    }

    for (idx, ph) in elf.program_headers.iter().enumerate() {
        let is_writable = (ph.p_flags & PF_W) != 0;
        let is_executable = (ph.p_flags & PF_X) != 0;
        let is_readable = (ph.p_flags & PF_R) != 0;

        if ph.p_type == PT_LOAD && is_writable && is_executable {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::WritableExecutableSegment,
                detail: format!(
                    "ELF PT_LOAD segment #{idx} has simultaneous {}W+X permissions",
                    if is_readable { "R+" } else { "" }
                ),
                severity_weight: 45,
            });
        } else if ph.p_type == PT_GNU_STACK && is_executable {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::ExecutableStack,
                detail: "ELF PT_GNU_STACK requests executable stack (PF_X)".to_string(),
                severity_weight: 25,
            });
        }
    }

    for sym in &elf.dynsyms {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name)
            && SUSPICIOUS_ELF_SYMBOLS.contains(&name)
            && !suspicious_imports.iter().any(|existing| existing == name)
        {
            suspicious_imports.push(name.to_string());
        }
    }

    if !suspicious_imports.is_empty() {
        let weight = ((suspicious_imports.len() as u32).saturating_mul(15)).min(35);
        anomalies.push(BinaryAnomaly {
            kind: BinaryAnomalyKind::SuspiciousImport,
            detail: format!(
                "ELF imports high-risk dynamic symbols: {}",
                suspicious_imports.join(", ")
            ),
            severity_weight: weight,
        });
    }

    BinaryReport {
        format,
        sections,
        suspicious_imports,
        anomalies,
        is_malformed: false,
    }
}

fn inspect_pe(data: &[u8]) -> BinaryReport {
    match PE::parse(data) {
        Ok(pe) => analyze_parsed_pe(&pe, data),
        Err(err) => {
            if looks_like_truncated_pe(data) {
                BinaryReport {
                    format: BinaryFormat::Unknown,
                    sections: Vec::new(),
                    suspicious_imports: Vec::new(),
                    anomalies: vec![BinaryAnomaly {
                        kind: BinaryAnomalyKind::MalformedHeader,
                        detail: format!("malformed or truncated PE binary: {err}"),
                        severity_weight: 35,
                    }],
                    is_malformed: true,
                }
            } else {
                BinaryReport::unknown()
            }
        }
    }
}

/// Distinguishes genuinely corrupted/truncated PE files starting with `MZ` from benign
/// ASCII text files that merely happen to begin with the characters `MZ`.
fn looks_like_truncated_pe(data: &[u8]) -> bool {
    if data.windows(4).any(|w| w == b"PE\0\0") {
        return true;
    }
    if data.len() >= 64 {
        let lfanew_bytes: [u8; 4] = [data[60], data[61], data[62], data[63]];
        let lfanew = u32::from_le_bytes(lfanew_bytes);
        // Realistic DOS headers set e_lfanew >= 0x40 and contain NUL bytes in DOS stub.
        let has_nul = data[..64].contains(&0);
        return has_nul && (0x40..=0x10_0000).contains(&lfanew);
    }
    false
}

fn analyze_parsed_pe(pe: &PE<'_>, data: &[u8]) -> BinaryReport {
    let format = if pe.is_64 {
        BinaryFormat::Pe64
    } else {
        BinaryFormat::Pe32
    };

    let mut sections = Vec::with_capacity(pe.sections.len());
    let mut anomalies = Vec::new();
    let mut suspicious_imports = Vec::new();

    for section in &pe.sections {
        let name = section
            .name()
            .ok()
            .filter(|n| !n.is_empty())
            .unwrap_or("<invalid>")
            .to_string();

        let chars = section.characteristics;
        let readable = (chars & IMAGE_SCN_MEM_READ) != 0;
        let writable = (chars & IMAGE_SCN_MEM_WRITE) != 0;
        let executable = (chars & IMAGE_SCN_MEM_EXECUTE) != 0;
        let contains_code = (chars & IMAGE_SCN_CNT_CODE) != 0;

        let offset = u64::from(section.pointer_to_raw_data);
        let size = u64::from(section.size_of_raw_data);

        let entropy = if size == 0 {
            0.0
        } else if let Some(slice) = safe_slice(data, offset, size) {
            shannon_entropy(slice)
        } else {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::SectionOutOfBounds,
                detail: format!(
                    "PE section '{name}' (raw_offset=0x{offset:x}, raw_size={size}) exceeds file size ({})",
                    data.len()
                ),
                severity_weight: 25,
            });
            0.0
        };

        if writable && executable {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::WritableExecutableSection,
                detail: format!("PE section '{name}' has simultaneous W+X permissions"),
                severity_weight: 45,
            });
        }

        if (executable || contains_code)
            && size >= MIN_SECTION_ENTROPY_BYTES as u64
            && entropy > HIGH_CODE_ENTROPY_THRESHOLD
        {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::HighEntropyCodeSection,
                detail: format!(
                    "PE code section '{name}' has high entropy ({entropy:.2} > {HIGH_CODE_ENTROPY_THRESHOLD:.1})"
                ),
                severity_weight: 30,
            });
        }

        if is_packer_section_name(&name) {
            anomalies.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::SuspiciousPackerSection,
                detail: format!("PE section '{name}' matches known packer signature"),
                severity_weight: 25,
            });
        }

        sections.push(SectionSummary {
            name,
            offset,
            size,
            readable,
            writable,
            executable,
            entropy,
        });
    }

    for import in &pe.imports {
        let name = import.name.as_ref();
        if SUSPICIOUS_PE_IMPORTS.contains(&name)
            && !suspicious_imports.iter().any(|existing| existing == name)
        {
            suspicious_imports.push(name.to_string());
        }
    }

    if !suspicious_imports.is_empty() {
        let weight = ((suspicious_imports.len() as u32).saturating_mul(15)).min(45);
        anomalies.push(BinaryAnomaly {
            kind: BinaryAnomalyKind::SuspiciousImport,
            detail: format!(
                "PE imports high-risk APIs: {}",
                suspicious_imports.join(", ")
            ),
            severity_weight: weight,
        });
    }

    BinaryReport {
        format,
        sections,
        suspicious_imports,
        anomalies,
        is_malformed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a valid, spec-compliant synthetic 64-bit ELF executable for unit tests.
    fn build_synthetic_elf64(
        section_flags: u64,
        segment_flags: u32,
        text_payload: &[u8],
    ) -> Vec<u8> {
        let shstrtab: &[u8] = b"\0.text\0.shstrtab\0";
        let text_offset: u64 = 64 + 56; // ELF header + 1 program header
        let text_size = text_payload.len() as u64;
        let strtab_offset = text_offset + text_size;
        let shoff = strtab_offset + shstrtab.len() as u64;
        let total_size = shoff + 3 * 64;

        let mut buf = Vec::with_capacity(total_size as usize);

        // ELF64 Header (64 bytes)
        buf.extend_from_slice(&[
            0x7f, b'E', b'L', b'F', // magic
            2,    // ELFCLASS64
            1,    // ELFDATA2LSB
            1,    // EV_CURRENT
            0,    // ELFOSABI_NONE
            0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        buf.extend_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
        buf.extend_from_slice(&62u16.to_le_bytes()); // e_machine = EM_X86_64
        buf.extend_from_slice(&1u32.to_le_bytes()); // e_version
        buf.extend_from_slice(&0x401000u64.to_le_bytes()); // e_entry
        buf.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf.extend_from_slice(&shoff.to_le_bytes()); // e_shoff
        buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf.extend_from_slice(&3u16.to_le_bytes()); // e_shnum
        buf.extend_from_slice(&2u16.to_le_bytes()); // e_shstrndx

        // Program Header 0: PT_LOAD (56 bytes)
        buf.extend_from_slice(&PT_LOAD.to_le_bytes()); // p_type
        buf.extend_from_slice(&segment_flags.to_le_bytes()); // p_flags
        buf.extend_from_slice(&0u64.to_le_bytes()); // p_offset
        buf.extend_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
        buf.extend_from_slice(&0x400000u64.to_le_bytes()); // p_paddr
        buf.extend_from_slice(&total_size.to_le_bytes()); // p_filesz
        buf.extend_from_slice(&total_size.to_le_bytes()); // p_memsz
        buf.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align

        // Section raw bytes
        buf.extend_from_slice(text_payload);
        buf.extend_from_slice(shstrtab);

        // Section Header 0: SHT_NULL (64 bytes)
        buf.extend_from_slice(&[0u8; 64]);

        // Section Header 1: .text (64 bytes)
        buf.extend_from_slice(&1u32.to_le_bytes()); // sh_name (".text")
        buf.extend_from_slice(&1u32.to_le_bytes()); // sh_type = SHT_PROGBITS
        buf.extend_from_slice(&section_flags.to_le_bytes()); // sh_flags
        buf.extend_from_slice(&0x401000u64.to_le_bytes()); // sh_addr
        buf.extend_from_slice(&text_offset.to_le_bytes()); // sh_offset
        buf.extend_from_slice(&text_size.to_le_bytes()); // sh_size
        buf.extend_from_slice(&0u32.to_le_bytes()); // sh_link
        buf.extend_from_slice(&0u32.to_le_bytes()); // sh_info
        buf.extend_from_slice(&16u64.to_le_bytes()); // sh_addralign
        buf.extend_from_slice(&0u64.to_le_bytes()); // sh_entsize

        // Section Header 2: .shstrtab (64 bytes)
        buf.extend_from_slice(&7u32.to_le_bytes()); // sh_name (".shstrtab")
        buf.extend_from_slice(&3u32.to_le_bytes()); // sh_type = SHT_STRTAB
        buf.extend_from_slice(&0u64.to_le_bytes()); // sh_flags
        buf.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
        buf.extend_from_slice(&strtab_offset.to_le_bytes()); // sh_offset
        buf.extend_from_slice(&(shstrtab.len() as u64).to_le_bytes()); // sh_size
        buf.extend_from_slice(&0u32.to_le_bytes()); // sh_link
        buf.extend_from_slice(&0u32.to_le_bytes()); // sh_info
        buf.extend_from_slice(&1u64.to_le_bytes()); // sh_addralign
        buf.extend_from_slice(&0u64.to_le_bytes()); // sh_entsize

        buf
    }

    /// Builds a valid minimal synthetic 64-bit PE (`PE32+`) binary with one section.
    fn build_synthetic_pe64(
        section_name: &[u8; 8],
        characteristics: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 0x200];

        // DOS Header
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew = 0x40

        // PE Signature at 0x40
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");

        // COFF Header at 0x44 (20 bytes)
        buf[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine = AMD64
        buf[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        buf[0x54..0x56].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader = 240
        buf[0x56..0x58].copy_from_slice(&0x0022u16.to_le_bytes()); // Characteristics

        // Optional Header (PE32+) at 0x58 (240 bytes)
        let opt = 0x58;
        buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // Magic = PE32+
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // Section Table entry at 0x58 + 240 = 0x148 (40 bytes)
        let sec = opt + 240;
        let raw_size = payload.len().max(0x200) as u32;
        buf[sec..sec + 8].copy_from_slice(section_name);
        buf[sec + 8..sec + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes()); // VirtualSize
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        buf[sec + 16..sec + 20].copy_from_slice(&raw_size.to_le_bytes()); // SizeOfRawData
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        buf[sec + 36..sec + 40].copy_from_slice(&characteristics.to_le_bytes());

        // Section raw payload padded to raw_size
        let mut padded = vec![0u8; raw_size as usize];
        padded[..payload.len()].copy_from_slice(payload);
        buf.extend_from_slice(&padded);
        buf
    }

    #[test]
    fn clean_elf64_has_no_anomalies() {
        let benign_code = vec![0x90u8; 512]; // NOP sled with entropy 0.0
        let elf = build_synthetic_elf64(
            u64::from(SHF_ALLOC | SHF_EXECINSTR),
            PF_R | PF_X,
            &benign_code,
        );
        let report = inspect_binary(&elf);
        assert_eq!(report.format, BinaryFormat::Elf64);
        assert!(!report.is_malformed);
        assert!(report.anomalies.is_empty());
    }

    #[test]
    fn detects_elf_wx_section_and_high_entropy_code() {
        // Uniform 0..=255 bytes repeated -> Shannon entropy 8.0 (> 7.4)
        let mut packed_code = Vec::with_capacity(1024);
        for _ in 0..4 {
            for b in 0u8..=255u8 {
                packed_code.push(b);
            }
        }
        let elf = build_synthetic_elf64(
            u64::from(SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR),
            PF_R | PF_W | PF_X,
            &packed_code,
        );
        let report = inspect_binary(&elf);
        assert_eq!(report.format, BinaryFormat::Elf64);
        assert!(
            report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::WritableExecutableSection)
        );
        assert!(
            report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::WritableExecutableSegment)
        );
        assert!(
            report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::HighEntropyCodeSection)
        );
    }

    #[test]
    fn detects_pe64_wx_section_and_packer_name() {
        let code = vec![0xCCu8; 512];
        let pe = build_synthetic_pe64(
            b"UPX1\0\0\0\0",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
            &code,
        );
        let report = inspect_binary(&pe);
        assert_eq!(report.format, BinaryFormat::Pe64);
        assert!(!report.is_malformed);
        assert!(
            report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::WritableExecutableSection)
        );
        assert!(
            report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::SuspiciousPackerSection)
        );
    }

    #[test]
    fn handles_corrupt_and_truncated_headers_without_panicking() {
        let truncated_elf = b"\x7fELF\x02\x01\x01\x00truncated";
        let elf_report = inspect_binary(truncated_elf);
        assert!(elf_report.is_malformed);
        assert!(
            elf_report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::MalformedHeader)
        );

        let mut truncated_pe = vec![0u8; 72];
        truncated_pe[0] = b'M';
        truncated_pe[1] = b'Z';
        truncated_pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        truncated_pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        let pe_report = inspect_binary(&truncated_pe);
        assert!(pe_report.is_malformed);
        assert!(
            pe_report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::MalformedHeader)
        );

        // Benign text starting with "MZ" must not false-positive as malformed PE.
        let text_report = inspect_binary(b"MZ is just initials in a text note");
        assert!(!text_report.is_malformed);
        assert_eq!(text_report.format, BinaryFormat::Unknown);
    }
}
