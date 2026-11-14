// SPDX-License-Identifier: MIT
#pragma once

#include <Linux/Utils/ELFParser.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <optional>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace WasmIRProbe {
constexpr uint64_t WasmMemoryPageSize = 64 * 1024;
constexpr uint64_t GuestStackReserve = 1024 * 1024;
constexpr uint64_t MaxWasmMemoryPages = 4096;
constexpr uint64_t GuestAddressWindowSize = WasmMemoryPageSize * MaxWasmMemoryPages;
constexpr uint64_t StaticPIELoadBias = 0x01000000;

struct ELFInputSegment {
  uint64_t Address {};
  uint64_t MemSize {};
  uint32_t Flags {};
  uint64_t FileOffset {};
  uint64_t FileSize {};
};

struct ELFInputRelocation {
  uint64_t Address {};
  uint64_t Value {};
};

struct ELFInitialStackMetadata {
  uint64_t PHDR {};
  uint64_t PHENT {};
  uint64_t PHNUM {};
  uint64_t Entry {};
  uint64_t PageSize {};
};

class ELFInput final {
public:
  ELFInput() = default;
  ELFInput(const ELFInput&) = delete;
  ELFInput& operator=(const ELFInput&) = delete;

  ~ELFInput() {
    Unmap();
  }

  bool Load(const std::string& Path, std::optional<uint64_t> RequestedEntry, std::string& Error) {
    Unmap();
    Segments.clear();
    ExecutableRanges.clear();
    Relocations.clear();
    EntryAddress = 0;
    OriginalEntryAddress = 0;
    LoadBiasAddress = 0;
    ProgramHeaderTableAddress.reset();
    ProgramHeaderEntrySize = 0;
    ProgramHeaderCountValue = 0;
    PageSize = 0;
    MemoryPageCount = 0;
    StackTopAddress = 0;
    Error.clear();
    PathName = Path;

    ScopedFD FD {open(Path.c_str(), O_RDONLY | O_CLOEXEC)};
    if (FD.Get() == -1) {
      Error = SystemError("could not open ELF input");
      return false;
    }

    struct stat Stat {};
    if (fstat(FD.Get(), &Stat) == -1) {
      Error = SystemError("could not stat ELF input");
      return false;
    }
    if (!S_ISREG(Stat.st_mode) || Stat.st_size < 0) {
      Error = "ELF input must be a regular file";
      return false;
    }
    const uint64_t FileSize = static_cast<uint64_t>(Stat.st_size);
    if (FileSize < sizeof(Elf64_Ehdr)) {
      Error = "ELF input is shorter than an ELF64 header";
      return false;
    }

    Elf64_Ehdr Header {};
    if (!ReadExact(FD.Get(), &Header, sizeof(Header), 0)) {
      Error = SystemError("could not read the complete ELF header");
      return false;
    }
    const bool IsStaticPIE = Header.e_type == ET_DYN;
    if (Header.e_ident[EI_MAG0] != ELFMAG0 || Header.e_ident[EI_MAG1] != ELFMAG1 ||
        Header.e_ident[EI_MAG2] != ELFMAG2 || Header.e_ident[EI_MAG3] != ELFMAG3 ||
        Header.e_ident[EI_CLASS] != ELFCLASS64 || Header.e_ident[EI_DATA] != ELFDATA2LSB ||
        Header.e_ident[EI_VERSION] != EV_CURRENT || Header.e_version != EV_CURRENT ||
        (Header.e_type != ET_EXEC && !IsStaticPIE) || Header.e_machine != EM_X86_64) {
      Error = "ELF input must be a little-endian x86-64 ELF64 ET_EXEC or ET_DYN file";
      return false;
    }
    LoadBiasAddress = IsStaticPIE ? StaticPIELoadBias : 0;
    if (Header.e_ehsize != sizeof(Elf64_Ehdr) || Header.e_phentsize != sizeof(Elf64_Phdr) ||
        Header.e_phnum == 0 || Header.e_phnum == PN_XNUM) {
      Error = "ELF input has unsupported ELF or program-header sizes";
      return false;
    }

    const uint64_t ProgramHeaderCount = Header.e_phnum;
    constexpr uint64_t MaxProgramHeaderCount = 65536 / sizeof(Elf64_Phdr);
    if (ProgramHeaderCount > MaxProgramHeaderCount ||
        ProgramHeaderCount > std::numeric_limits<uint64_t>::max() / sizeof(Elf64_Phdr)) {
      Error = "ELF input has too many program headers";
      return false;
    }
    const uint64_t ProgramHeaderBytes = ProgramHeaderCount * sizeof(Elf64_Phdr);
    if (Header.e_phoff > FileSize || ProgramHeaderBytes > FileSize - Header.e_phoff ||
        !FitsOffT(Header.e_phoff) || !FitsOffT(Header.e_phoff + ProgramHeaderBytes)) {
      Error = "ELF program-header table is outside the input file";
      return false;
    }

    std::vector<Elf64_Phdr> ExactProgramHeaders(static_cast<size_t>(ProgramHeaderCount));
    if (!ReadExact(FD.Get(), ExactProgramHeaders.data(), ProgramHeaderBytes, Header.e_phoff)) {
      Error = SystemError("could not read the complete ELF program-header table");
      return false;
    }
    std::optional<Elf64_Phdr> DynamicHeader;
    for (const auto& ProgramHeader : ExactProgramHeaders) {
      if (ProgramHeader.p_type == PT_INTERP) {
        Error = "ELF input must have no PT_INTERP segment";
        return false;
      }
      if (ProgramHeader.p_type != PT_DYNAMIC) {
        continue;
      }
      if (!IsStaticPIE || DynamicHeader.has_value()) {
        Error = "PT_DYNAMIC is accepted only once in static PIE input";
        return false;
      }
      if (ProgramHeader.p_filesz == 0 || ProgramHeader.p_filesz > ProgramHeader.p_memsz ||
          ProgramHeader.p_filesz % sizeof(Elf64_Dyn) != 0 ||
          ProgramHeader.p_offset > std::numeric_limits<uint64_t>::max() - ProgramHeader.p_filesz ||
          ProgramHeader.p_offset + ProgramHeader.p_filesz > FileSize ||
          !FitsOffT(ProgramHeader.p_offset) || !FitsOffT(ProgramHeader.p_offset + ProgramHeader.p_filesz)) {
        Error = "PT_DYNAMIC has an invalid file range or size";
        return false;
      }
      DynamicHeader = ProgramHeader;
    }
    if (IsStaticPIE && !DynamicHeader.has_value()) {
      Error = "ET_DYN input is missing the PT_DYNAMIC metadata required for static PIE";
      return false;
    }

    ELFParser Parser;
    if (!Parser.ReadElf(FD.Release())) {
      Error = "the shared ELF parser rejected the input";
      return false;
    }
    if (std::memcmp(&Parser.ehdr, &Header, sizeof(Header)) != 0 ||
        Parser.phdrs.size() != ExactProgramHeaders.size() ||
        std::memcmp(Parser.phdrs.data(), ExactProgramHeaders.data(),
                    ExactProgramHeaders.size() * sizeof(Elf64_Phdr)) != 0) {
      Error = "ELF headers changed while the input was being parsed";
      return false;
    }

    struct stat PostParseStat {};
    if (fstat(Parser.fd, &PostParseStat) == -1 || PostParseStat.st_size < 0) {
      Error = SystemError("could not restat ELF input");
      return false;
    }
    const uint64_t CurrentFileSize = static_cast<uint64_t>(PostParseStat.st_size);
    if (CurrentFileSize != FileSize) {
      Error = "ELF input size changed while it was being parsed";
      return false;
    }
    std::vector<Elf64_Phdr> CurrentProgramHeaders(ExactProgramHeaders.size());
    if (!ReadExact(Parser.fd, CurrentProgramHeaders.data(), ProgramHeaderBytes, Header.e_phoff) ||
        std::memcmp(CurrentProgramHeaders.data(), ExactProgramHeaders.data(),
                    ExactProgramHeaders.size() * sizeof(Elf64_Phdr)) != 0) {
      Error = "ELF program headers changed while the input was being parsed";
      return false;
    }

    const uint64_t PageSize = static_cast<uint64_t>(sysconf(_SC_PAGESIZE));
    if (PageSize == 0 || (PageSize & (PageSize - 1)) != 0) {
      Error = "host page size is invalid";
      return false;
    }
    this->PageSize = PageSize;
    ProgramHeaderEntrySize = Header.e_phentsize;
    ProgramHeaderCountValue = Header.e_phnum;

    for (const auto& ProgramHeader : Parser.phdrs) {
      if (ProgramHeader.p_type != PT_LOAD) {
        continue;
      }
      if (ProgramHeader.p_filesz > ProgramHeader.p_memsz) {
        Error = "PT_LOAD file size exceeds its memory size";
        return false;
      }
      if (ProgramHeader.p_offset > std::numeric_limits<uint64_t>::max() - ProgramHeader.p_filesz ||
          ProgramHeader.p_offset + ProgramHeader.p_filesz > CurrentFileSize ||
          !FitsOffT(ProgramHeader.p_offset) || !FitsOffT(ProgramHeader.p_offset + ProgramHeader.p_filesz)) {
        Error = "PT_LOAD file range is outside the input file";
        return false;
      }
      if (ProgramHeader.p_vaddr > std::numeric_limits<uint64_t>::max() - LoadBiasAddress) {
        Error = "PT_LOAD rebased address overflows";
        return false;
      }
      const uint64_t RebasedAddress = LoadBiasAddress + ProgramHeader.p_vaddr;
      if (RebasedAddress > std::numeric_limits<uintptr_t>::max() ||
          ProgramHeader.p_memsz > std::numeric_limits<uintptr_t>::max() - RebasedAddress) {
        Error = "PT_LOAD virtual-address range overflows the host address space";
        return false;
      }
      if (ProgramHeader.p_align > 1 &&
          ((ProgramHeader.p_align & (ProgramHeader.p_align - 1)) != 0 ||
           (ProgramHeader.p_vaddr & (ProgramHeader.p_align - 1)) !=
             (ProgramHeader.p_offset & (ProgramHeader.p_align - 1)) ||
           (RebasedAddress & (ProgramHeader.p_align - 1)) !=
             (ProgramHeader.p_offset & (ProgramHeader.p_align - 1)))) {
        Error = "PT_LOAD alignment is invalid";
        return false;
      }
      if (ProgramHeader.p_memsz == 0) {
        continue;
      }

      const uintptr_t Address = static_cast<uintptr_t>(RebasedAddress);
      const uintptr_t End = Address + static_cast<uintptr_t>(ProgramHeader.p_memsz);
      if (Address < 0x10000 && End != 0) {
        Error = "PT_LOAD overlaps the low 64 KiB reserved for the guest frame";
        return false;
      }
      const uintptr_t PageStart = Address & ~(static_cast<uintptr_t>(PageSize) - 1);
      uintptr_t PageEnd = End;
      const uintptr_t Remainder = End & (static_cast<uintptr_t>(PageSize) - 1);
      if (Remainder != 0) {
        const uintptr_t Add = static_cast<uintptr_t>(PageSize) - Remainder;
        if (End > std::numeric_limits<uintptr_t>::max() - Add) {
          Error = "PT_LOAD page range overflows the host address space";
          return false;
        }
        PageEnd = End + Add;
      }

      Segments.push_back({RebasedAddress, ProgramHeader.p_memsz, ProgramHeader.p_flags,
                          ProgramHeader.p_offset, ProgramHeader.p_filesz});
      const int Protection = ((ProgramHeader.p_flags & PF_R) ? PROT_READ : 0) |
        ((ProgramHeader.p_flags & PF_W) ? PROT_WRITE : 0) |
        ((ProgramHeader.p_flags & PF_X) ? PROT_EXEC : 0);
      ProtectionEvents.push_back({PageStart, Protection, true});
      ProtectionEvents.push_back({PageEnd, Protection, false});
      if ((ProgramHeader.p_flags & PF_X) != 0) {
        ExecutableRanges.emplace_back(RebasedAddress, ProgramHeader.p_memsz);
      }
    }
    if (Segments.empty()) {
      Error = "ELF input has no nonempty PT_LOAD segments";
      return false;
    }
    FindProgramHeaderTableAddress(Header.e_phoff, ProgramHeaderBytes);

    if (DynamicHeader.has_value() && !ParseStaticPIEDynamic(Parser, *DynamicHeader, CurrentFileSize, Error)) {
      return false;
    }

    uint64_t HighestSegmentEnd = 0;
    for (const auto& Segment : Segments) {
      HighestSegmentEnd = std::max(HighestSegmentEnd, Segment.Address + Segment.MemSize);
    }
    if (HighestSegmentEnd > std::numeric_limits<uint64_t>::max() - GuestStackReserve) {
      Error = "ELF segments leave no address space for the guest stack";
      return false;
    }
    const uint64_t MinimumStackTop = HighestSegmentEnd + GuestStackReserve;
    const uint64_t StackTopRemainder = MinimumStackTop % WasmMemoryPageSize;
    if (StackTopRemainder != 0 &&
        MinimumStackTop > std::numeric_limits<uint64_t>::max() - (WasmMemoryPageSize - StackTopRemainder)) {
      Error = "ELF stack top overflows the guest address space";
      return false;
    }
    StackTopAddress = StackTopRemainder == 0 ? MinimumStackTop
      : MinimumStackTop + (WasmMemoryPageSize - StackTopRemainder);
    MemoryPageCount = StackTopAddress / WasmMemoryPageSize;
    if (MemoryPageCount == 0) {
      MemoryPageCount = 1;
      StackTopAddress = WasmMemoryPageSize;
    }
    if (MemoryPageCount > MaxWasmMemoryPages) {
      Error = "ELF input requires more than the 4096-page Wasm memory limit";
      return false;
    }

    if (Header.e_entry > std::numeric_limits<uint64_t>::max() - LoadBiasAddress) {
      Error = "ELF entry address overflows after applying the load bias";
      return false;
    }
    OriginalEntryAddress = LoadBiasAddress + Header.e_entry;
    const uint64_t Entry = RequestedEntry.value_or(OriginalEntryAddress);
    bool EntryIsExecutable = false;
    for (const auto& Segment : Segments) {
      if ((Segment.Flags & PF_X) != 0 && Entry >= Segment.Address &&
          Entry - Segment.Address < Segment.FileSize) {
        EntryIsExecutable = true;
        break;
      }
    }
    if (!EntryIsExecutable) {
      Error = "selected ELF entry is not in file-backed executable PT_LOAD data";
      return false;
    }
    EntryAddress = Entry;

    if (!BuildProtectionRuns(Error) || !MapSegments(Error)) {
      return false;
    }
    for (const auto& Segment : Segments) {
      if (Segment.FileSize != 0 &&
          !ReadExact(Parser.fd, reinterpret_cast<void*>(static_cast<uintptr_t>(Segment.Address)),
                     Segment.FileSize, Segment.FileOffset)) {
        Error = SystemError("could not read the complete PT_LOAD file contents");
        return false;
      }
    }
    for (const auto& Relocation : Relocations) {
      std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(Relocation.Address)),
                  &Relocation.Value, sizeof(Relocation.Value));
    }
    for (const auto& Run : ProtectionRuns) {
      if (mprotect(reinterpret_cast<void*>(Run.Start), Run.End - Run.Start, Run.Protection) == -1) {
        Error = SystemError("could not set PT_LOAD page permissions");
        return false;
      }
    }
    return true;
  }

  uint64_t Entry() const {
    return EntryAddress;
  }

  uint64_t OriginalEntry() const {
    return OriginalEntryAddress;
  }

  const std::string& Path() const {
    return PathName;
  }

  const std::vector<ELFInputSegment>& GetSegments() const {
    return Segments;
  }

  const std::vector<std::pair<uint64_t, uint64_t>>& GetExecutableRanges() const {
    return ExecutableRanges;
  }

  uint64_t MemoryPages() const {
    return MemoryPageCount;
  }

  uint64_t StackTop() const {
    return StackTopAddress;
  }

  uint64_t LoadBias() const {
    return LoadBiasAddress;
  }

  const std::vector<ELFInputRelocation>& GetRelocations() const {
    return Relocations;
  }

  std::optional<ELFInitialStackMetadata> GetInitialStackMetadata() const {
    if (!ProgramHeaderTableAddress.has_value()) {
      return std::nullopt;
    }
    return ELFInitialStackMetadata {
      .PHDR = *ProgramHeaderTableAddress,
      .PHENT = ProgramHeaderEntrySize,
      .PHNUM = ProgramHeaderCountValue,
      .Entry = OriginalEntryAddress,
      .PageSize = 4096,
    };
  }

private:
  struct ScopedFD {
    explicit ScopedFD(int FD)
      : Value {FD} {}
    ~ScopedFD() {
      if (Value != -1) {
        close(Value);
      }
    }
    int Get() const {
      return Value;
    }
    int Release() {
      const int Result = Value;
      Value = -1;
      return Result;
    }
    int Value;
  };

  struct ProtectionEvent {
    uintptr_t Address {};
    int Protection {};
    bool Add {};
  };

  struct ProtectionRun {
    uintptr_t Start {};
    uintptr_t End {};
    int Protection {};
  };

  struct Mapping {
    uintptr_t Start {};
    size_t Length {};
  };

  static bool FitsOffT(uint64_t Value) {
    return Value <= static_cast<uint64_t>(std::numeric_limits<off_t>::max());
  }

  static bool ReadExact(int FD, void* Buffer, uint64_t Length, uint64_t Offset) {
    if (!FitsOffT(Offset) || Length > std::numeric_limits<size_t>::max() ||
        Length > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - Offset) {
      errno = EOVERFLOW;
      return false;
    }
    auto* Bytes = static_cast<uint8_t*>(Buffer);
    uint64_t Total = 0;
    while (Total < Length) {
      const uint64_t Remaining = Length - Total;
      const size_t Chunk = static_cast<size_t>(std::min<uint64_t>(Remaining, static_cast<uint64_t>(SSIZE_MAX)));
      const ssize_t Result = pread(FD, Bytes + static_cast<size_t>(Total), Chunk,
                                   static_cast<off_t>(Offset + Total));
      if (Result < 0 && errno == EINTR) {
        continue;
      }
      if (Result <= 0) {
        if (Result == 0) {
          errno = EIO;
        }
        return false;
      }
      Total += static_cast<uint64_t>(Result);
    }
    return true;
  }

  static std::string SystemError(const char* Message) {
    return std::string {Message} + ": " + std::strerror(errno);
  }

  void FindProgramHeaderTableAddress(uint64_t FileOffset, uint64_t TableSize) {
    std::optional<uint64_t> CandidateAddress;
    for (const auto& Segment : Segments) {
      if (FileOffset < Segment.FileOffset) {
        continue;
      }
      const uint64_t SegmentOffset = FileOffset - Segment.FileOffset;
      if (SegmentOffset > Segment.FileSize || TableSize > Segment.FileSize - SegmentOffset ||
          SegmentOffset > std::numeric_limits<uint64_t>::max() - Segment.Address) {
        continue;
      }
      const uint64_t Address = Segment.Address + SegmentOffset;
      if (CandidateAddress.has_value() && *CandidateAddress != Address) {
        ProgramHeaderTableAddress.reset();
        return;
      }
      CandidateAddress = Address;
    }
    ProgramHeaderTableAddress = CandidateAddress;
  }

  static bool AddSignedOffset(uint64_t Base, int64_t Offset, uint64_t& Result) {
    if (Offset >= 0) {
      const uint64_t PositiveOffset = static_cast<uint64_t>(Offset);
      if (Base > std::numeric_limits<uint64_t>::max() - PositiveOffset) {
        return false;
      }
      Result = Base + PositiveOffset;
      return true;
    }
    const uint64_t Magnitude = uint64_t {0} - static_cast<uint64_t>(Offset);
    if (Magnitude > Base) {
      return false;
    }
    Result = Base - Magnitude;
    return true;
  }

  static bool FindVirtualFileRange(const ELFParser& Parser, uint64_t Address, uint64_t Size,
                                   uint64_t& FileOffset, std::string& Error) {
    if (Address > static_cast<uint64_t>(std::numeric_limits<ptrdiff_t>::max())) {
      Error = "PT_DYNAMIC relocation table address is outside the ELF parser range";
      return false;
    }
    const off_t ParserFileOffset = Parser.VAToFile(static_cast<ptrdiff_t>(Address));
    for (const auto& ProgramHeader : Parser.phdrs) {
      if (ProgramHeader.p_type != PT_LOAD || Address < ProgramHeader.p_vaddr) {
        continue;
      }
      const uint64_t SegmentOffset = Address - ProgramHeader.p_vaddr;
      if (SegmentOffset > ProgramHeader.p_filesz || Size > ProgramHeader.p_filesz - SegmentOffset ||
          ProgramHeader.p_offset > std::numeric_limits<uint64_t>::max() - SegmentOffset) {
        continue;
      }
      const uint64_t Candidate = ProgramHeader.p_offset + SegmentOffset;
      if (!FitsOffT(Candidate) || Candidate != static_cast<uint64_t>(ParserFileOffset)) {
        continue;
      }
      FileOffset = Candidate;
      return true;
    }
    Error = "PT_DYNAMIC relocation table is not fully file-backed by a PT_LOAD segment";
    return false;
  }

  bool ParseStaticPIEDynamic(const ELFParser& Parser, const Elf64_Phdr& DynamicHeader,
                             uint64_t FileSize, std::string& Error) {
    constexpr uint64_t MaximumDynamicTableSize = 1024 * 1024;
    constexpr uint64_t MaximumRelaTableSize = 1024 * 1024;
    if (DynamicHeader.p_filesz > MaximumDynamicTableSize ||
        DynamicHeader.p_filesz > std::numeric_limits<size_t>::max()) {
      Error = "PT_DYNAMIC table exceeds the supported metadata size";
      return false;
    }
    if (DynamicHeader.p_offset > FileSize || DynamicHeader.p_filesz > FileSize - DynamicHeader.p_offset) {
      Error = "PT_DYNAMIC table is outside the input file";
      return false;
    }

    const size_t DynamicEntryCount = static_cast<size_t>(DynamicHeader.p_filesz / sizeof(Elf64_Dyn));
    std::vector<Elf64_Dyn> DynamicEntries(DynamicEntryCount);
    if (!ReadExact(Parser.fd, DynamicEntries.data(), DynamicHeader.p_filesz, DynamicHeader.p_offset)) {
      Error = SystemError("could not read the complete PT_DYNAMIC table");
      return false;
    }

    std::optional<uint64_t> RelaAddress;
    std::optional<uint64_t> RelaSize;
    std::optional<uint64_t> RelaEntrySize;
    std::optional<uint64_t> RelaCount;
    bool HasPIEFlag = false;
    bool SawNull = false;
    const auto SetOnce = [&Error](std::optional<uint64_t>& Field, uint64_t Value, const char* Name) {
      if (Field.has_value()) {
        Error = std::string {"PT_DYNAMIC contains duplicate "} + Name;
        return false;
      }
      Field = Value;
      return true;
    };

    for (const auto& Dynamic : DynamicEntries) {
      const int64_t Tag = Dynamic.d_tag;
      if (SawNull) {
        if (Tag != DT_NULL) {
          Error = "PT_DYNAMIC contains entries after DT_NULL";
          return false;
        }
        continue;
      }
      if (Tag == DT_NULL) {
        SawNull = true;
        continue;
      }
      const uint64_t Value = Dynamic.d_un.d_val;
      switch (Tag) {
      case DT_NEEDED:
        Error = "static PIE input with DT_NEEDED is unsupported";
        return false;
      case DT_RELA:
        if (!SetOnce(RelaAddress, Dynamic.d_un.d_ptr, "DT_RELA")) return false;
        break;
      case DT_RELASZ:
        if (!SetOnce(RelaSize, Value, "DT_RELASZ")) return false;
        break;
      case DT_RELAENT:
        if (!SetOnce(RelaEntrySize, Value, "DT_RELAENT")) return false;
        break;
#ifdef DT_RELACOUNT
      case DT_RELACOUNT:
        if (!SetOnce(RelaCount, Value, "DT_RELACOUNT")) return false;
        break;
#endif
      case DT_FLAGS_1:
        if ((Value & DF_1_PIE) == 0 || (Value & ~static_cast<uint64_t>(DF_1_PIE)) != 0) {
          Error = "PT_DYNAMIC flags are outside the supported static PIE profile";
          return false;
        }
        HasPIEFlag = true;
        break;
      case DT_FLAGS:
        if (Value != 0) {
          Error = "PT_DYNAMIC requires unsupported DT_FLAGS behavior";
          return false;
        }
        break;
      case DT_DEBUG:
      case DT_HASH:
      case DT_STRTAB:
      case DT_SYMTAB:
      case DT_STRSZ:
      case DT_SYMENT:
#ifdef DT_GNU_HASH
      case DT_GNU_HASH:
#endif
        // These are inert metadata for the supported symbol-free RELATIVE relocation subset.
        break;
      case DT_REL:
      case DT_RELSZ:
      case DT_RELENT:
      case DT_PLTRELSZ:
      case DT_PLTGOT:
      case DT_PLTREL:
      case DT_JMPREL:
      case DT_TEXTREL:
        Error = "PT_DYNAMIC requests unsupported REL/PLT/text relocations";
        return false;
#ifdef DT_RELR
      case DT_RELR:
      case DT_RELRSZ:
      case DT_RELRENT:
        Error = "PT_DYNAMIC RELR relocations are unsupported";
        return false;
#endif
      default:
        Error = std::string {"PT_DYNAMIC contains unsupported tag "} + std::to_string(Tag);
        return false;
      }
    }
    if (!SawNull || !HasPIEFlag) {
      Error = "PT_DYNAMIC must terminate with DT_NULL and identify a PIE with DT_FLAGS_1";
      return false;
    }

    const bool HasAnyRela = RelaAddress.has_value() || RelaSize.has_value() || RelaEntrySize.has_value();
    if (!HasAnyRela) {
      if (RelaCount.has_value()) {
        Error = "DT_RELACOUNT is present without a DT_RELA table";
        return false;
      }
      return true;
    }
    if (!RelaAddress.has_value() || !RelaSize.has_value() || !RelaEntrySize.has_value() ||
        *RelaEntrySize != sizeof(Elf64_Rela) || *RelaSize % sizeof(Elf64_Rela) != 0) {
      Error = "PT_DYNAMIC has an incomplete or malformed DT_RELA table description";
      return false;
    }
    const uint64_t Count = *RelaSize / sizeof(Elf64_Rela);
    if (RelaCount.has_value() && *RelaCount > Count) {
      Error = "DT_RELACOUNT exceeds the number of DT_RELA entries";
      return false;
    }
    if (*RelaSize == 0) {
      return true;
    }
    if (*RelaSize > MaximumRelaTableSize || *RelaSize > std::numeric_limits<size_t>::max()) {
      Error = "DT_RELA table does not fit host memory";
      return false;
    }

    uint64_t RelaFileOffset {};
    if (!FindVirtualFileRange(Parser, *RelaAddress, *RelaSize, RelaFileOffset, Error)) {
      return false;
    }
    std::vector<Elf64_Rela> RelaEntries(static_cast<size_t>(Count));
    if (!ReadExact(Parser.fd, RelaEntries.data(), *RelaSize, RelaFileOffset)) {
      Error = SystemError("could not read the complete DT_RELA table");
      return false;
    }

    for (const auto& Rela : RelaEntries) {
      const uint32_t RelocationType = ELF64_R_TYPE(Rela.r_info);
      const uint32_t SymbolIndex = ELF64_R_SYM(Rela.r_info);
      if (RelocationType == R_X86_64_NONE) {
        continue;
      }
      if (RelocationType != R_X86_64_RELATIVE) {
        Error = std::string {"unsupported static PIE relocation type "} + std::to_string(RelocationType);
        return false;
      }
      if (SymbolIndex != 0) {
        Error = "R_X86_64_RELATIVE relocation must have symbol index zero";
        return false;
      }
      if (Rela.r_offset > std::numeric_limits<uint64_t>::max() - LoadBiasAddress) {
        Error = "R_X86_64_RELATIVE target address overflows after rebasing";
        return false;
      }
      const uint64_t Address = LoadBiasAddress + Rela.r_offset;
      if (Address < 0x10000 || Address > GuestAddressWindowSize - sizeof(uint64_t)) {
        Error = "R_X86_64_RELATIVE target is outside the guest address window";
        return false;
      }
      bool TargetIsMapped = false;
      for (const auto& Segment : Segments) {
        if (Address >= Segment.Address && Address - Segment.Address <= Segment.MemSize &&
            sizeof(uint64_t) <= Segment.MemSize - (Address - Segment.Address)) {
          TargetIsMapped = true;
          break;
        }
      }
      if (!TargetIsMapped) {
        Error = "R_X86_64_RELATIVE target is not inside a PT_LOAD segment";
        return false;
      }
      uint64_t ValueAddress {};
      if (!AddSignedOffset(LoadBiasAddress, Rela.r_addend, ValueAddress) ||
          ValueAddress >= GuestAddressWindowSize) {
        Error = "R_X86_64_RELATIVE result is outside the guest address window";
        return false;
      }
      Relocations.push_back({Address, ValueAddress});
    }
    return true;
  }

  bool BuildProtectionRuns(std::string& Error) {
    std::sort(ProtectionEvents.begin(), ProtectionEvents.end(), [](const auto& A, const auto& B) {
      if (A.Address != B.Address) {
        return A.Address < B.Address;
      }
      return A.Add < B.Add;
    });

    std::array<unsigned, 3> Active {};
    unsigned ActiveSegments = 0;
    uintptr_t Previous = ProtectionEvents.front().Address;
    size_t Index = 0;
    while (Index < ProtectionEvents.size()) {
      const uintptr_t Current = ProtectionEvents[Index].Address;
      const int Protection = (Active[0] ? PROT_READ : 0) | (Active[1] ? PROT_WRITE : 0) |
        (Active[2] ? PROT_EXEC : 0);
      if (Previous < Current && ActiveSegments != 0) {
        if (!ProtectionRuns.empty() && ProtectionRuns.back().End == Previous &&
            ProtectionRuns.back().Protection == Protection) {
          ProtectionRuns.back().End = Current;
        } else {
          ProtectionRuns.push_back({Previous, Current, Protection});
        }
      }

      while (Index < ProtectionEvents.size() && ProtectionEvents[Index].Address == Current) {
        const auto& Event = ProtectionEvents[Index++];
        if (Event.Add) {
          ++ActiveSegments;
        } else if (ActiveSegments == 0) {
          Error = "invalid PT_LOAD page-permission ranges";
          return false;
        } else {
          --ActiveSegments;
        }
        for (size_t Bit = 0; Bit < Active.size(); ++Bit) {
          const int Flag = Bit == 0 ? PROT_READ : Bit == 1 ? PROT_WRITE : PROT_EXEC;
          if ((Event.Protection & Flag) == 0) {
            continue;
          }
          if (Event.Add) {
            ++Active[Bit];
          } else if (Active[Bit] == 0) {
            Error = "invalid PT_LOAD page-permission ranges";
            return false;
          } else {
            --Active[Bit];
          }
        }
      }
      Previous = Current;
    }
    if (ProtectionRuns.empty()) {
      Error = "ELF input has no mappable PT_LOAD pages";
      return false;
    }
    return true;
  }

  bool MapSegments(std::string& Error) {
    for (const auto& Run : ProtectionRuns) {
      const uintptr_t Length64 = Run.End - Run.Start;
      if (Length64 == 0 || Length64 > std::numeric_limits<size_t>::max()) {
        Error = "PT_LOAD mapping size does not fit the host size type";
        return false;
      }
      const size_t Length = static_cast<size_t>(Length64);
      void* const Wanted = reinterpret_cast<void*>(Run.Start);
      void* const Mapped = mmap(Wanted, Length, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (Mapped == MAP_FAILED) {
        Error = SystemError("could not reserve PT_LOAD address range without replacing a mapping");
        return false;
      }
      if (Mapped != Wanted) {
        munmap(Mapped, Length);
        Error = "host did not honor the requested non-replacing PT_LOAD address";
        return false;
      }
      Mappings.push_back({Run.Start, Length});
    }
    return true;
  }

  void Unmap() {
    for (const auto& Mapping : Mappings) {
      munmap(reinterpret_cast<void*>(Mapping.Start), Mapping.Length);
    }
    Mappings.clear();
    ProtectionEvents.clear();
    ProtectionRuns.clear();
  }

  std::string PathName;
  uint64_t EntryAddress {};
  uint64_t OriginalEntryAddress {};
  uint64_t LoadBiasAddress {};
  std::optional<uint64_t> ProgramHeaderTableAddress;
  uint64_t ProgramHeaderEntrySize {};
  uint64_t ProgramHeaderCountValue {};
  uint64_t PageSize {};
  uint64_t MemoryPageCount {};
  uint64_t StackTopAddress {};
  std::vector<ELFInputSegment> Segments;
  std::vector<ELFInputRelocation> Relocations;
  std::vector<std::pair<uint64_t, uint64_t>> ExecutableRanges;
  std::vector<ProtectionEvent> ProtectionEvents;
  std::vector<ProtectionRun> ProtectionRuns;
  std::vector<Mapping> Mappings;
};

} // namespace WasmIRProbe
