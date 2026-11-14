// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <cstdint>
#include <elf.h>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <sys/auxv.h>
#include <utility>
#include <vector>

namespace WasmIRProbe {

struct ELFProcessStackParams {
  // Guest linear-memory address interval available to the initial process stack.
  uint64_t StackLimit {};
  uint64_t StackTop {};

  // Loader-derived guest addresses and ELF64 program-header metadata.
  uint64_t PHDR {};
  uint64_t PHENT {};
  uint64_t PHNUM {};
  uint64_t Entry {};
  uint64_t PageSize {};

  std::string_view ExecutablePath;
  std::span<const std::string_view> Argv;
  std::span<const std::string_view> Envp;
  std::array<uint8_t, 16> Random {};

  uint64_t UID {};
  uint64_t EUID {};
  uint64_t GID {};
  uint64_t EGID {};
  uint64_t Secure {};
};

struct ELFProcessStackImage {
  // Bytes are guest linear-memory contents for [RSP, StackTop).
  // The caller copies them at this guest address and initializes frame.RSP to RSP.
  uint64_t RSP {};
  uint64_t RandomAddress {};
  uint64_t ExecutablePathAddress {};
  std::vector<uint8_t> Bytes;
};

inline bool BuildELFProcessStack(const ELFProcessStackParams& Params, ELFProcessStackImage& Image,
                                std::string& Error) {
  Image = {};
  Error.clear();

  const auto Fail = [&Image, &Error](const char* Message) {
    Image = {};
    Error = Message;
    return false;
  };
  const auto AddSize = [](uint64_t A, uint64_t B, uint64_t& Result) {
    if (A > std::numeric_limits<uint64_t>::max() - B) {
      return false;
    }
    Result = A + B;
    return true;
  };
  const auto AddStringSize = [&AddSize](uint64_t& Total, std::string_view Value) {
    if (Value.find('\0') != std::string_view::npos ||
        Value.size() >= std::numeric_limits<uint64_t>::max()) {
      return false;
    }
    uint64_t NewTotal {};
    if (!AddSize(Total, static_cast<uint64_t>(Value.size()) + 1, NewTotal)) {
      return false;
    }
    Total = NewTotal;
    return true;
  };

  if (Params.StackTop <= Params.StackLimit) {
    return Fail("initial stack range is empty or reversed");
  }
  if (Params.PageSize == 0 || (Params.PageSize & (Params.PageSize - 1)) != 0) {
    return Fail("guest page size must be a nonzero power of two");
  }
  if (Params.PHENT != sizeof(Elf64_Phdr) || Params.PHNUM == 0) {
    return Fail("initial stack requires a nonzero ELF64 PHNUM and 56-byte PHENT");
  }
  if (Params.PHNUM > std::numeric_limits<uint64_t>::max() / Params.PHENT) {
    return Fail("program-header table size overflows");
  }
  const uint64_t ProgramHeaderTableSize = Params.PHNUM * Params.PHENT;
  uint64_t ProgramHeaderTableEnd {};
  if (!AddSize(Params.PHDR, ProgramHeaderTableSize, ProgramHeaderTableEnd)) {
    return Fail("program-header table guest address overflows");
  }
  (void)ProgramHeaderTableEnd;
  if (Params.Secure > 1) {
    return Fail("AT_SECURE must be zero or one");
  }
  if (Params.ExecutablePath.empty()) {
    return Fail("executable path must be present for AT_EXECFN");
  }

  uint64_t StringBytes = 0;
  for (const auto Argument : Params.Argv) {
    if (!AddStringSize(StringBytes, Argument)) {
      return Fail("argv string contains NUL or its size overflows");
    }
  }
  for (const auto Environment : Params.Envp) {
    if (!AddStringSize(StringBytes, Environment)) {
      return Fail("envp string contains NUL or its size overflows");
    }
  }
  if (!AddStringSize(StringBytes, Params.ExecutablePath)) {
    return Fail("executable path contains NUL or its size overflows");
  }

  constexpr uint64_t WordSize = sizeof(uint64_t);
  constexpr uint64_t AuxEntrySize = 2 * sizeof(uint64_t);
  constexpr uint64_t AuxEntryCount = 15;
  uint64_t WordCount = 3; // argc, argv NULL, envp NULL
  if (Params.Argv.size() > std::numeric_limits<uint64_t>::max() - WordCount) {
    return Fail("argv pointer count overflows");
  }
  WordCount += static_cast<uint64_t>(Params.Argv.size());
  if (Params.Envp.size() > std::numeric_limits<uint64_t>::max() - WordCount) {
    return Fail("envp pointer count overflows");
  }
  WordCount += static_cast<uint64_t>(Params.Envp.size());
  if (WordCount > std::numeric_limits<uint64_t>::max() / WordSize) {
    return Fail("initial stack word table size overflows");
  }
  const uint64_t WordTableSize = WordCount * WordSize;
  const uint64_t AuxTableSize = AuxEntryCount * AuxEntrySize;
  uint64_t StackTopWithRandom {};
  if (Params.StackTop < 16) {
    return Fail("initial stack range cannot hold AT_RANDOM");
  }
  const uint64_t RandomAddress = (Params.StackTop - 16) & ~uint64_t {0xf};
  if (RandomAddress < Params.StackLimit) {
    return Fail("initial stack range cannot hold AT_RANDOM");
  }
  StackTopWithRandom = RandomAddress;
  if (StringBytes > StackTopWithRandom || StackTopWithRandom - StringBytes < Params.StackLimit) {
    return Fail("argv/envp strings do not fit the initial stack range");
  }
  const uint64_t StringStart = StackTopWithRandom - StringBytes;
  uint64_t TableSize {};
  if (!AddSize(WordTableSize, AuxTableSize, TableSize) || TableSize > StringStart ||
      StringStart - TableSize < Params.StackLimit) {
    return Fail("argc/argv/envp/auxv tables do not fit the initial stack range");
  }
  const uint64_t UnalignedRSP = StringStart - TableSize;
  const uint64_t RSP = UnalignedRSP & ~uint64_t {0xf};
  if (RSP < Params.StackLimit || RSP > Params.StackTop) {
    return Fail("aligned initial RSP is outside the stack range");
  }
  const uint64_t BytesSize = Params.StackTop - RSP;
  if (BytesSize > std::numeric_limits<size_t>::max()) {
    return Fail("initial stack image does not fit host memory");
  }

  Image.RSP = RSP;
  Image.RandomAddress = RandomAddress;
  Image.ExecutablePathAddress = StringStart + StringBytes -
    (static_cast<uint64_t>(Params.ExecutablePath.size()) + 1);
  Image.Bytes.assign(static_cast<size_t>(BytesSize), 0);

  const auto StoreU64 = [&Image, &Params](uint64_t Address, uint64_t Value) {
    if (Address < Image.RSP || Address > Params.StackTop || Params.StackTop - Address < sizeof(uint64_t)) {
      return false;
    }
    const size_t Offset = static_cast<size_t>(Address - Image.RSP);
    for (size_t Byte = 0; Byte < sizeof(uint64_t); ++Byte) {
      Image.Bytes[Offset + Byte] = static_cast<uint8_t>(Value >> (Byte * 8));
    }
    return true;
  };
  const auto StoreBytes = [&Image, &Params](uint64_t Address, std::string_view Value) {
    const uint64_t Length = static_cast<uint64_t>(Value.size()) + 1;
    if (Address < Image.RSP || Address > Params.StackTop || Params.StackTop - Address < Length) {
      return false;
    }
    const size_t Offset = static_cast<size_t>(Address - Image.RSP);
    for (size_t Byte = 0; Byte < Value.size(); ++Byte) {
      Image.Bytes[Offset + Byte] = static_cast<uint8_t>(Value[Byte]);
    }
    Image.Bytes[Offset + Value.size()] = 0;
    return true;
  };

  uint64_t StringAddress = StringStart;
  const uint64_t ArgvTable = RSP + WordSize;
  uint64_t PointerTable = ArgvTable;
  if (!StoreU64(RSP, static_cast<uint64_t>(Params.Argv.size()))) {
    return Fail("could not encode argc on the initial stack");
  }
  for (const auto Argument : Params.Argv) {
    if (!StoreU64(PointerTable, StringAddress) || !StoreBytes(StringAddress, Argument)) {
      return Fail("could not encode argv on the initial stack");
    }
    PointerTable += WordSize;
    StringAddress += static_cast<uint64_t>(Argument.size()) + 1;
  }
  if (!StoreU64(PointerTable, 0)) {
    return Fail("could not terminate argv on the initial stack");
  }
  PointerTable += WordSize;
  for (const auto Environment : Params.Envp) {
    if (!StoreU64(PointerTable, StringAddress) || !StoreBytes(StringAddress, Environment)) {
      return Fail("could not encode envp on the initial stack");
    }
    PointerTable += WordSize;
    StringAddress += static_cast<uint64_t>(Environment.size()) + 1;
  }
  if (!StoreU64(PointerTable, 0)) {
    return Fail("could not terminate envp on the initial stack");
  }
  PointerTable += WordSize;

  const uint64_t ExecutablePathAddress = StringAddress;
  if (ExecutablePathAddress != Image.ExecutablePathAddress ||
      !StoreBytes(ExecutablePathAddress, Params.ExecutablePath)) {
    return Fail("could not encode AT_EXECFN on the initial stack");
  }
  StringAddress += static_cast<uint64_t>(Params.ExecutablePath.size()) + 1;
  if (StringAddress != RandomAddress) {
    return Fail("initial stack string layout is inconsistent");
  }

  const std::array<std::pair<uint64_t, uint64_t>, AuxEntryCount> Auxv {{
    {AT_PHDR, Params.PHDR},
    {AT_PHENT, Params.PHENT},
    {AT_PHNUM, Params.PHNUM},
    {AT_PAGESZ, Params.PageSize},
    {AT_BASE, 0},
    {AT_FLAGS, 0},
    {AT_ENTRY, Params.Entry},
    {AT_UID, Params.UID},
    {AT_EUID, Params.EUID},
    {AT_GID, Params.GID},
    {AT_EGID, Params.EGID},
    {AT_SECURE, Params.Secure},
    {AT_RANDOM, RandomAddress},
    {AT_EXECFN, ExecutablePathAddress},
    {AT_NULL, 0},
  }};
  for (const auto& [Type, Value] : Auxv) {
    if (!StoreU64(PointerTable, Type) || !StoreU64(PointerTable + WordSize, Value)) {
      return Fail("could not encode auxv on the initial stack");
    }
    PointerTable += AuxEntrySize;
  }
  if (PointerTable > StringStart) {
    return Fail("initial stack auxv overlaps its strings");
  }

  const size_t RandomOffset = static_cast<size_t>(RandomAddress - RSP);
  for (size_t Byte = 0; Byte < Params.Random.size(); ++Byte) {
    Image.Bytes[RandomOffset + Byte] = Params.Random[Byte];
  }
  return true;
}

} // namespace WasmIRProbe
