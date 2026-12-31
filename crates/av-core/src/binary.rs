//! Layer 3 zero-trust structural binary inspection (`ELF`, `PE`, and `Mach-O`) using `goblin`.
//!
//! All parsing is defensive and strictly non-panicking: corrupted, truncated, or
//! crafted binaries with maliciously inflated `virtual_size` fields are inspected
//! via bounds-checked slicing and never trigger panics or unbounded allocations.
//!
//! Covers:
//! - `ELF` (32/64): `W+X` sections/segments, `PT_GNU_STACK` executable stack, code entropy `> 7.4`,
//!   packers, out-of-bounds sections, high-risk dynamic symbols.
//! - `PE` (32/64): `W+X` sections, code entropy `> 7.4`, packers, injection API imports,
//!   COFF timestomping, high-entropy trailing overlays, MSVC Rich Header XOR integrity, and
//!   Authenticode (`WIN_CERTIFICATE` / PKCS#7 X.509) signature inspection.
//! - `Mach-O` (32/64/Fat): `__TEXT`/`__DATA` `W+X` segments, code entropy `> 7.4`, packers,
//!   and macOS injection/memory-loading imports.

use goblin::elf::Elf;
use goblin::elf::program_header::{PF_R, PF_W, PF_X, PT_GNU_STACK, PT_LOAD};
use goblin::elf::section_header::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
use goblin::mach::{Mach, MachO};
use goblin::pe::PE;
use goblin::pe::section_table::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use serde::{Deserialize, Serialize};

use crate::hashing::shannon_entropy;
use crate::signature::{DigitalSignatureInfo, inspect_pe_authenticode};

/// Shannon entropy threshold above which an executable/code section or PE overlay is flagged
/// as potentially packed or encrypted (mandated by Aegis Section 4: `> 7.4`).
pub const HIGH_CODE_ENTROPY_THRESHOLD: f64 = 7.4;

/// Minimum raw section byte length before applying the high-entropy code heuristic
/// to avoid statistical false positives on tiny stub sections.
const MIN_SECTION_ENTROPY_BYTES: usize = 256;

/// Minimum unreferenced PE trailing overlay bytes before applying high-entropy overlay heuristic.
const MIN_PE_OVERLAY_BYTES: usize = 1024;

/// Lower plausible Unix epoch for PE COFF timestamps (1990-01-01T00:00:00Z).
/// Note: `0` is explicitly allowed because modern reproducible toolchains zero `TimeDateStamp`.
const MIN_PLAUSIBLE_PE_TIMESTAMP: u32 = 631_152_000;

/// Upper plausible Unix epoch for PE COFF timestamps (2035-01-01T00:00:00Z).
const MAX_PLAUSIBLE_PE_TIMESTAMP: u32 = 2_051_222_400;

/// Mach-O VM protection bitflags (`vm_prot_t`).
const VM_PROT_READ: u32 = 0x01;
const VM_PROT_WRITE: u32 = 0x02;
const VM_PROT_EXECUTE: u32 = 0x04;

/// Mach-O section attribute indicating pure machine instructions (`S_ATTR_PURE_INSTRUCTIONS`).
const MACHO_S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;

/// Known packer or obfuscator section names commonly observed in packed executables.
const PACKER_SECTION_NAMES: &[&str] = &[
    "upx0", "upx1", "upx2", ".upx0", ".upx1", "__upx", ".aspack", ".adata", ".themida", ".vmp0",
    ".vmp1", ".vmp2", ".enigma1", ".enigma2", ".petite", ".mpress1", ".mpress2", ".nsp0", ".nsp1",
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

/// High-risk macOS Mach-O imports associated with anti-debugging, injection, or in-memory loading.
const SUSPICIOUS_MACHO_IMPORTS: &[&str] = &[
    "ptrace",
    "_ptrace",
    "task_for_pid",
    "_task_for_pid",
    "mach_vm_write",
    "_mach_vm_write",
    "mach_vm_protect",
    "_mach_vm_protect",
    "NSCreateObjectFileImageFromMemory",
    "_NSCreateObjectFileImageFromMemory",
];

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
    /// 32-bit Mach-O executable (macOS/Darwin).
    MachO32,
    /// 64-bit Mach-O executable (macOS/Darwin).
    MachO64,
    /// Universal multi-architecture Fat Mach-O container (macOS/Darwin).
    MachOFat,
    /// Non-executable or unrecognized/malformed container.
    Unknown,
}

/// Categories of structural anomalies discovered during binary inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryAnomalyKind {
    /// Executable section simultaneously marked Writable and Executable (`W+X`).
    WritableExecutableSection,
    /// Executable segment (`PT_LOAD` in ELF or `LC_SEGMENT` in Mach-O) simultaneously marked `W+X`.
    WritableExecutableSegment,
    /// ELF `PT_GNU_STACK` program header requests an executable stack (`PF_X`).
    ExecutableStack,
    /// Executable/code section has Shannon entropy strictly above [`HIGH_CODE_ENTROPY_THRESHOLD`].
    HighEntropyCodeSection,
    /// Section name matches a known packer or crypter signature (e.g., UPX, VMProtect, Themida).
    SuspiciousPackerSection,
    /// Binary imports APIs commonly used for process injection or fileless execution.
    SuspiciousImport,
    /// File starts with executable magic bytes (`\x7fELF`, `MZ`+`PE`, or Mach-O) but failed structural parsing.
    MalformedHeader,
    /// Section file offset and raw size reference bytes beyond the end of the file.
    SectionOutOfBounds,
    /// PE COFF `TimeDateStamp` exhibits timestomping (far future or anomalous pre-1990 non-zero date).
    SuspiciousTimestamp,
    /// PE contains substantial unreferenced high-entropy trailing overlay bytes (`> 7.4` entropy).
    SuspiciousOverlay,
    /// PE MSVC Rich Header XOR checksum does not match header contents (possible spoofing/tampering).
    CorruptRichHeader,
    /// PE declares an Authenticode Certificate Table that failed structural/PKCS#7 X.509 validation.
    InvalidDigitalSignature,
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

/// Summary metadata for an individual ELF, PE, or Mach-O section.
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
    /// Digital signature metadata when present (e.g., PE Authenticode PKCS#7 X.509).
    pub digital_signature: Option<DigitalSignatureInfo>,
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
            digital_signature: None,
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

/// Inspects an arbitrary byte buffer for `ELF`, `PE`, or `Mach-O` executable structures without panicking.
///
/// Behavior:
/// - Non-executable files return [`BinaryFormat::Unknown`] with `is_malformed == false`.
/// - Valid `ELF`, `PE`, and `Mach-O` binaries are inspected for `W+X` sections/segments,
///   executable stack, code entropy `> 7.4`, packer names, out-of-bounds sections, injection
///   imports, PE timestomping/overlay/Rich Header anomalies, and PE Authenticode certificates.
/// - Corrupted or truncated executable headers are captured safely as [`BinaryAnomalyKind::MalformedHeader`].
///
/// Complexity: $O(|data|)$ time and $O(S + I)$ auxiliary space where $S$ is section count and
/// $I$ is suspicious import count.
pub fn inspect_binary(data: &[u8]) -> BinaryReport {
    if data.starts_with(b"\x7fELF") {
        return inspect_elf(data);
    }

    if data.starts_with(b"MZ") {
        return inspect_pe(data);
    }

    if is_macho_magic(data) {
        return inspect_macho(data);
    }

    BinaryReport::unknown()
}

/// Detects single-arch (`0xFEEDFACE`/`0xCEFAEDFE`/`0xFEEDFACF`/`0xCFFAEDFE`) or Universal
/// Fat Mach-O (`0xCAFEBABE` with plausible `nfat_arch` in `1..=20`, distinguishing from Java `.class`).
fn is_macho_magic(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    match magic {
        0xFEED_FACE | 0xCEFA_EDFE | 0xFEED_FACF | 0xCFFA_EDFE => true,
        0xCAFE_BABE => {
            if data.len() < 8 {
                return false;
            }
            let nfat_arch = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
            // Java class files place minor_version (u16) + major_version (>= 45) here,
            // so `nfat_arch` is >= 45 for Java bytecode and <= 20 for realistic Mach-O Fat binaries.
            (1..=20).contains(&nfat_arch)
        }
        _ => false,
    }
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
                digital_signature: None,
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
        digital_signature: None,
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
                    digital_signature: None,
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
    let mut max_section_end: usize = 0;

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

        if let (Ok(off_usize), Ok(size_usize)) = (usize::try_from(offset), usize::try_from(size))
            && let Some(end) = off_usize.checked_add(size_usize)
        {
            max_section_end = max_section_end.max(end);
        }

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

    // Advanced PE heuristic 1: COFF timestomping detection.
    let timestamp = pe.header.coff_header.time_date_stamp;
    if timestamp != 0
        && !(MIN_PLAUSIBLE_PE_TIMESTAMP..=MAX_PLAUSIBLE_PE_TIMESTAMP).contains(&timestamp)
    {
        anomalies.push(BinaryAnomaly {
            kind: BinaryAnomalyKind::SuspiciousTimestamp,
            detail: format!(
                "PE COFF TimeDateStamp ({timestamp}) falls outside plausible build range (possible timestomping)"
            ),
            severity_weight: 15,
        });
    }

    // Advanced PE heuristic 2: MSVC Rich Header XOR checksum integrity.
    if let Some(reason) = inspect_pe_rich_header(data, pe.header.dos_header.pe_pointer) {
        anomalies.push(BinaryAnomaly {
            kind: BinaryAnomalyKind::CorruptRichHeader,
            detail: reason,
            severity_weight: 20,
        });
    }

    // Advanced PE heuristic 3: Authenticode Certificate Table (IMAGE_DIRECTORY_ENTRY_SECURITY).
    let mut cert_region: Option<(usize, usize)> = None;
    let digital_signature = pe
        .header
        .optional_header
        .and_then(|opt| opt.data_directories.get_certificate_table().copied())
        .map(|dd| {
            let sig = inspect_pe_authenticode(data, dd.virtual_address, dd.size);
            if sig.structure_valid
                && let (Ok(off), Ok(sz)) = (
                    usize::try_from(dd.virtual_address),
                    usize::try_from(dd.size),
                )
                && let Some(end) = off.checked_add(sz)
            {
                cert_region = Some((off, end));
            } else if sig.present && !sig.structure_valid {
                anomalies.push(BinaryAnomaly {
                    kind: BinaryAnomalyKind::InvalidDigitalSignature,
                    detail: sig
                        .detail
                        .clone()
                        .unwrap_or_else(|| "invalid PE Authenticode signature".to_string()),
                    severity_weight: 25,
                });
            }
            sig
        });

    // Advanced PE heuristic 4: High-entropy trailing overlay detection (excluding valid Authenticode tail).
    if max_section_end > 0 && max_section_end < data.len() {
        let overlay_end = match cert_region {
            Some((cert_start, _)) if cert_start >= max_section_end => cert_start,
            _ => data.len(),
        };
        if let Some(overlay) = data.get(max_section_end..overlay_end)
            && overlay.len() >= MIN_PE_OVERLAY_BYTES
        {
            let overlay_entropy = shannon_entropy(overlay);
            if overlay_entropy > HIGH_CODE_ENTROPY_THRESHOLD {
                anomalies.push(BinaryAnomaly {
                    kind: BinaryAnomalyKind::SuspiciousOverlay,
                    detail: format!(
                        "PE has {} unreferenced high-entropy overlay bytes (entropy={overlay_entropy:.2} > {HIGH_CODE_ENTROPY_THRESHOLD:.1})",
                        overlay.len()
                    ),
                    severity_weight: 25,
                });
            }
        }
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
        digital_signature,
        is_malformed: false,
    }
}

/// Validates an MSVC Rich Header between DOS stub (`0x80`) and `e_lfanew` if present.
///
/// Returns `Some(detail)` if a `Rich` marker exists but its `DanS` sentinel is missing or
/// its XOR checksum fails verification; returns `None` if absent or valid.
fn inspect_pe_rich_header(data: &[u8], pe_pointer: u32) -> Option<String> {
    let pe_off = usize::try_from(pe_pointer).ok()?;
    if pe_off <= 0x80 || pe_off > data.len() {
        return None;
    }

    let stub_region = data.get(0x80..pe_off)?;
    let rich_rel = stub_region.windows(4).position(|w| w == b"Rich")?;
    let rich_pos = 0x80usize.checked_add(rich_rel)?;
    let key_bytes = data.get(rich_pos + 4..rich_pos + 8)?;
    let xor_key = u32::from_le_bytes([key_bytes[0], key_bytes[1], key_bytes[2], key_bytes[3]]);

    // Locate XOR-encoded "DanS" (0x536E6144) dword before "Rich".
    let encoded_dans = 0x536E_6144u32 ^ xor_key;
    let encoded_dans_bytes = encoded_dans.to_le_bytes();

    let search_area = data.get(0x40..rich_pos)?;
    let dans_rel = search_area.windows(4).position(|w| w == encoded_dans_bytes);
    let Some(dans_rel) = dans_rel else {
        return Some(
            "PE contains 'Rich' marker without matching XOR-encoded 'DanS' header".to_string(),
        );
    };
    let dans_pos = 0x40usize.checked_add(dans_rel)?;

    // Compute canonical Rich Header checksum over DOS header [0..dans_pos] (excluding e_lfanew [0x3c..0x40])
    // plus decoded (comp_id, count) pairs from [dans_pos + 16 .. rich_pos].
    let mut checksum = u32::try_from(dans_pos).ok()?;
    for (idx, &byte) in data.get(..dans_pos)?.iter().enumerate() {
        if (0x3c..0x40).contains(&idx) {
            continue;
        }
        checksum = checksum.wrapping_add(u32::from(byte).rotate_left((idx & 31) as u32));
    }

    let entries_start = dans_pos.checked_add(16)?;
    let entries_bytes = data.get(entries_start..rich_pos)?;
    if !entries_bytes.len().is_multiple_of(8) {
        return Some("PE Rich Header entry table length is not 8-byte aligned".to_string());
    }

    for pair in entries_bytes.as_chunks::<8>().0 {
        let comp_id = u32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]]) ^ xor_key;
        let count = u32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]]) ^ xor_key;
        checksum = checksum.wrapping_add(comp_id.rotate_left(count & 31));
    }

    if checksum != xor_key {
        return Some(format!(
            "PE Rich Header checksum mismatch (computed=0x{checksum:08x}, declared=0x{xor_key:08x})"
        ));
    }

    None
}

fn inspect_macho(data: &[u8]) -> BinaryReport {
    match Mach::parse(data) {
        Ok(Mach::Binary(macho)) => {
            let format = if macho.is_64 {
                BinaryFormat::MachO64
            } else {
                BinaryFormat::MachO32
            };
            let mut sections = Vec::new();
            let mut suspicious_imports = Vec::new();
            let mut anomalies = Vec::new();
            analyze_macho_slice(
                &macho,
                data,
                &mut sections,
                &mut suspicious_imports,
                &mut anomalies,
            );
            BinaryReport {
                format,
                sections,
                suspicious_imports,
                anomalies,
                digital_signature: None,
                is_malformed: false,
            }
        }
        Ok(Mach::Fat(fat)) => {
            let mut sections = Vec::new();
            let mut suspicious_imports = Vec::new();
            let mut anomalies = Vec::new();
            if let Ok(arches) = fat.arches() {
                for arch in arches {
                    if let Some(slice) =
                        safe_slice(data, u64::from(arch.offset), u64::from(arch.size))
                        && let Ok(macho) = MachO::parse(slice, 0)
                    {
                        analyze_macho_slice(
                            &macho,
                            slice,
                            &mut sections,
                            &mut suspicious_imports,
                            &mut anomalies,
                        );
                    }
                }
            }
            BinaryReport {
                format: BinaryFormat::MachOFat,
                sections,
                suspicious_imports,
                anomalies,
                digital_signature: None,
                is_malformed: false,
            }
        }
        Err(err) => BinaryReport {
            format: BinaryFormat::Unknown,
            sections: Vec::new(),
            suspicious_imports: Vec::new(),
            anomalies: vec![BinaryAnomaly {
                kind: BinaryAnomalyKind::MalformedHeader,
                detail: format!("malformed or truncated Mach-O binary: {err}"),
                severity_weight: 35,
            }],
            digital_signature: None,
            is_malformed: true,
        },
    }
}

fn analyze_macho_slice(
    macho: &MachO<'_>,
    slice_data: &[u8],
    sections_out: &mut Vec<SectionSummary>,
    suspicious_imports_out: &mut Vec<String>,
    anomalies_out: &mut Vec<BinaryAnomaly>,
) {
    for segment in &macho.segments {
        let seg_name = segment
            .name()
            .ok()
            .filter(|n| !n.is_empty())
            .unwrap_or("<unnamed>")
            .to_string();

        let readable = (segment.initprot & VM_PROT_READ) != 0;
        let writable = (segment.initprot & VM_PROT_WRITE) != 0;
        let executable = (segment.initprot & VM_PROT_EXECUTE) != 0;

        if writable && executable {
            anomalies_out.push(BinaryAnomaly {
                kind: BinaryAnomalyKind::WritableExecutableSegment,
                detail: format!("Mach-O segment '{seg_name}' has simultaneous W+X initprot"),
                severity_weight: 45,
            });
        }

        if let Ok(seg_sections) = segment.sections() {
            for (sec, _sec_data) in seg_sections {
                let sec_name = sec
                    .name()
                    .ok()
                    .filter(|n| !n.is_empty())
                    .unwrap_or("<unnamed>")
                    .to_string();
                let full_name = format!("{seg_name},{sec_name}");

                let offset = u64::from(sec.offset);
                let size = sec.size;
                let is_code = executable || (sec.flags & MACHO_S_ATTR_PURE_INSTRUCTIONS) != 0;

                let entropy = if size == 0 || offset == 0 {
                    0.0
                } else if let Some(raw) = safe_slice(slice_data, offset, size) {
                    shannon_entropy(raw)
                } else {
                    anomalies_out.push(BinaryAnomaly {
                        kind: BinaryAnomalyKind::SectionOutOfBounds,
                        detail: format!(
                            "Mach-O section '{full_name}' (offset=0x{offset:x}, size={size}) exceeds binary size ({})",
                            slice_data.len()
                        ),
                        severity_weight: 25,
                    });
                    0.0
                };

                if is_code
                    && size >= MIN_SECTION_ENTROPY_BYTES as u64
                    && entropy > HIGH_CODE_ENTROPY_THRESHOLD
                {
                    anomalies_out.push(BinaryAnomaly {
                        kind: BinaryAnomalyKind::HighEntropyCodeSection,
                        detail: format!(
                            "Mach-O code section '{full_name}' has high entropy ({entropy:.2} > {HIGH_CODE_ENTROPY_THRESHOLD:.1})"
                        ),
                        severity_weight: 30,
                    });
                }

                if is_packer_section_name(&sec_name) || is_packer_section_name(&seg_name) {
                    anomalies_out.push(BinaryAnomaly {
                        kind: BinaryAnomalyKind::SuspiciousPackerSection,
                        detail: format!(
                            "Mach-O section '{full_name}' matches known packer signature"
                        ),
                        severity_weight: 25,
                    });
                }

                sections_out.push(SectionSummary {
                    name: full_name,
                    offset,
                    size,
                    readable,
                    writable,
                    executable,
                    entropy,
                });
            }
        }
    }

    if let Ok(imports) = macho.imports() {
        for imp in imports {
            if SUSPICIOUS_MACHO_IMPORTS.contains(&imp.name)
                && !suspicious_imports_out.iter().any(|s| s == imp.name)
            {
                suspicious_imports_out.push(imp.name.to_string());
            }
        }
    }
    for sym_res in macho.symbols() {
        if let Ok((name, _)) = sym_res
            && SUSPICIOUS_MACHO_IMPORTS.contains(&name)
            && !suspicious_imports_out.iter().any(|s| s == name)
        {
            suspicious_imports_out.push(name.to_string());
        }
    }

    if !suspicious_imports_out.is_empty() {
        let weight = ((suspicious_imports_out.len() as u32).saturating_mul(15)).min(35);
        anomalies_out.push(BinaryAnomaly {
            kind: BinaryAnomalyKind::SuspiciousImport,
            detail: format!(
                "Mach-O imports high-risk symbols: {}",
                suspicious_imports_out.join(", ")
            ),
            severity_weight: weight,
        });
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
        let text_offset: u64 = 64 + 56;
        let text_size = text_payload.len() as u64;
        let strtab_offset = text_offset + text_size;
        let shoff = strtab_offset + shstrtab.len() as u64;
        let total_size = shoff + 3 * 64;

        let mut buf = Vec::with_capacity(total_size as usize);

        buf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&62u16.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&0x401000u64.to_le_bytes());
        buf.extend_from_slice(&64u64.to_le_bytes());
        buf.extend_from_slice(&shoff.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&64u16.to_le_bytes());
        buf.extend_from_slice(&56u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&64u16.to_le_bytes());
        buf.extend_from_slice(&3u16.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());

        buf.extend_from_slice(&PT_LOAD.to_le_bytes());
        buf.extend_from_slice(&segment_flags.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&0x400000u64.to_le_bytes());
        buf.extend_from_slice(&0x400000u64.to_le_bytes());
        buf.extend_from_slice(&total_size.to_le_bytes());
        buf.extend_from_slice(&total_size.to_le_bytes());
        buf.extend_from_slice(&0x1000u64.to_le_bytes());

        buf.extend_from_slice(text_payload);
        buf.extend_from_slice(shstrtab);

        buf.extend_from_slice(&[0u8; 64]);

        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&section_flags.to_le_bytes());
        buf.extend_from_slice(&0x401000u64.to_le_bytes());
        buf.extend_from_slice(&text_offset.to_le_bytes());
        buf.extend_from_slice(&text_size.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&16u64.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());

        buf.extend_from_slice(&7u32.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&strtab_offset.to_le_bytes());
        buf.extend_from_slice(&(shstrtab.len() as u64).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&1u64.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());

        buf
    }

    /// Builds a valid minimal synthetic 64-bit PE (`PE32+`) binary with one section.
    fn build_synthetic_pe64(
        section_name: &[u8; 8],
        characteristics: u32,
        timestamp: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 0x200];

        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());

        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        buf[0x48..0x4c].copy_from_slice(&timestamp.to_le_bytes());
        buf[0x54..0x56].copy_from_slice(&240u16.to_le_bytes());
        buf[0x56..0x58].copy_from_slice(&0x0022u16.to_le_bytes());

        let opt = 0x58;
        buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

        let sec = opt + 240;
        let raw_size = payload.len().max(0x200) as u32;
        buf[sec..sec + 8].copy_from_slice(section_name);
        buf[sec + 8..sec + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&raw_size.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&characteristics.to_le_bytes());

        let mut padded = vec![0u8; raw_size as usize];
        padded[..payload.len()].copy_from_slice(payload);
        buf.extend_from_slice(&padded);
        buf
    }

    /// Builds a valid minimal synthetic 64-bit little-endian Mach-O binary with one `LC_SEGMENT_64`.
    fn build_synthetic_macho64(initprot: u32, text_payload: &[u8]) -> Vec<u8> {
        let header_size = 32usize;
        let seg_cmd_size = 72usize;
        let sec_size = 80usize;
        let cmdsize = (seg_cmd_size + sec_size) as u32;
        let text_offset = (header_size + seg_cmd_size + sec_size) as u32;
        let total_size = text_offset as usize + text_payload.len();

        let mut buf = Vec::with_capacity(total_size);

        // mach_header_64 (32 bytes)
        buf.extend_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
        buf.extend_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
        buf.extend_from_slice(&3u32.to_le_bytes()); // CPU_SUBTYPE_X86_64_ALL
        buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf.extend_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        buf.extend_from_slice(&cmdsize.to_le_bytes()); // sizeofcmds
        buf.extend_from_slice(&0u32.to_le_bytes()); // flags
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

        // LC_SEGMENT_64 (72 bytes)
        buf.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
        buf.extend_from_slice(&cmdsize.to_le_bytes());
        let mut segname = [0u8; 16];
        segname[..6].copy_from_slice(b"__TEXT");
        buf.extend_from_slice(&segname);
        buf.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
        buf.extend_from_slice(&0x1000u64.to_le_bytes()); // vmsize
        buf.extend_from_slice(&0u64.to_le_bytes()); // fileoff
        buf.extend_from_slice(&(total_size as u64).to_le_bytes()); // filesize
        buf.extend_from_slice(&7u32.to_le_bytes()); // maxprot
        buf.extend_from_slice(&initprot.to_le_bytes()); // initprot
        buf.extend_from_slice(&1u32.to_le_bytes()); // nsects = 1
        buf.extend_from_slice(&0u32.to_le_bytes()); // flags

        // section_64 (80 bytes)
        let mut sectname = [0u8; 16];
        sectname[..6].copy_from_slice(b"__text");
        buf.extend_from_slice(&sectname);
        buf.extend_from_slice(&segname);
        buf.extend_from_slice(&0x1_0000_0100u64.to_le_bytes()); // addr
        buf.extend_from_slice(&(text_payload.len() as u64).to_le_bytes()); // size
        buf.extend_from_slice(&text_offset.to_le_bytes()); // offset
        buf.extend_from_slice(&4u32.to_le_bytes()); // align
        buf.extend_from_slice(&0u32.to_le_bytes()); // reloff
        buf.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        buf.extend_from_slice(&MACHO_S_ATTR_PURE_INSTRUCTIONS.to_le_bytes()); // flags
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved3

        buf.extend_from_slice(text_payload);
        buf
    }

    fn high_entropy_bytes(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            out.push((i % 256) as u8);
        }
        out
    }

    #[test]
    fn clean_elf64_has_no_anomalies() {
        let benign_code = vec![0x90u8; 512];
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
        let packed_code = high_entropy_bytes(1024);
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
    fn detects_pe64_wx_section_packer_timestomping_and_overlay() {
        let code = vec![0xCCu8; 512];
        let mut pe = build_synthetic_pe64(
            b"UPX1\0\0\0\0",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
            0xFFFF_FFFF, // far-future timestomped COFF header
            &code,
        );
        // Append high-entropy trailing overlay (> 1024 bytes).
        pe.extend_from_slice(&high_entropy_bytes(2048));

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
        assert!(
            report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::SuspiciousTimestamp)
        );
        assert!(
            report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::SuspiciousOverlay)
        );
    }

    #[test]
    fn detects_macho64_clean_wx_high_entropy_and_ignores_java_class() {
        let clean = build_synthetic_macho64(VM_PROT_READ | VM_PROT_EXECUTE, &vec![0x90u8; 512]);
        let clean_report = inspect_binary(&clean);
        assert_eq!(clean_report.format, BinaryFormat::MachO64);
        assert!(!clean_report.is_malformed);
        assert!(clean_report.anomalies.is_empty());

        let hostile = build_synthetic_macho64(
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
            &high_entropy_bytes(1024),
        );
        let hostile_report = inspect_binary(&hostile);
        assert_eq!(hostile_report.format, BinaryFormat::MachO64);
        assert!(
            hostile_report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::WritableExecutableSegment)
        );
        assert!(
            hostile_report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::HighEntropyCodeSection)
        );

        // Java 17 .class file starts with CAFEBABE 0000 003D (major=61) -> must NOT trigger Mach-O error.
        let java_class = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0x00, 0x10];
        let java_report = inspect_binary(&java_class);
        assert_eq!(java_report.format, BinaryFormat::Unknown);
        assert!(!java_report.is_malformed);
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

        let truncated_macho = [0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00];
        let macho_report = inspect_binary(&truncated_macho);
        assert!(macho_report.is_malformed);
        assert!(
            macho_report
                .anomalies
                .iter()
                .any(|a| a.kind == BinaryAnomalyKind::MalformedHeader)
        );

        let text_report = inspect_binary(b"MZ is just initials in a text note");
        assert!(!text_report.is_malformed);
        assert_eq!(text_report.format, BinaryFormat::Unknown);
    }
}
