// SPDX-License-Identifier: MIT
#pragma once

#include "Interface/Core/X86Tables/X86Tables.h"
#include "Interface/IR/IR.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/CodeCache.h>
#include <FEXCore/Utils/ThreadPoolAllocator.h>
#include <FEXCore/fextl/set.h>
#include <FEXCore/fextl/vector.h>
#include <FEXCore/fextl/robin_map.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <optional>

namespace FEXCore::Context {
class ContextImpl;
}

namespace FEXCore::Frontend {
class Decoder final {
public:
  enum class DecodedBlockStatus {
    SUCCESS,
    INVALID_INST,
    NOEXEC_INST,
    PARTIAL_DECODE_INST,
    BAD_RELOCATION,
    UNIMPLEMENTED_INST,
    BREAKPOINT_0,
    BREAKPOINT_1,
    BREAKPOINT_2,
    BREAKPOINT_3,
  };

  enum class DataMaskType : uint8_t { NONE, MOV, BRANCH, DISP, NOP };

  struct DataMask final {
    uint64_t FieldAddress;
    DataMaskType Type;
    uint8_t ValueSize;
  };

  // New Frontend decoding
  struct DecodedBlocks final {
    uint64_t Entry {};
    uint64_t Size {};
    uint64_t NumInstructions {};
    FEXCore::X86Tables::DecodedInst* DecodedInstructions;
    DecodedBlockStatus BlockStatus;
    bool IsEntryPoint {};
    bool ForceFullSMCDetection {};
    fextl::vector<DataMask> DataMasks;
  };

  struct SortedU64Set final {
    using const_iterator = fextl::vector<uint64_t>::const_iterator;
    using iterator = fextl::vector<uint64_t>::iterator;

    fextl::vector<uint64_t> Data;

    [[nodiscard]] bool empty() const noexcept {
      return Data.empty();
    }

    [[nodiscard]] size_t size() const noexcept {
      return Data.size();
    }

    [[nodiscard]] const_iterator begin() const noexcept {
      return Data.begin();
    }

    [[nodiscard]] const_iterator end() const noexcept {
      return Data.end();
    }

    [[nodiscard]] iterator begin() noexcept {
      return Data.begin();
    }

    [[nodiscard]] iterator end() noexcept {
      return Data.end();
    }

    [[nodiscard]] bool contains(uint64_t Key) const noexcept {
      if (Data.size() <= 8U) {
        for (uint64_t V : Data) {
          if (V == Key) {
            return true;
          }
          if (V > Key) {
            return false;
          }
        }
        return false;
      }
      return std::binary_search(Data.begin(), Data.end(), Key);
    }

    void insert(uint64_t Key) {
      if (Data.empty() || Key > Data.back()) {
        Data.push_back(Key);
        return;
      }
      auto It = std::lower_bound(Data.begin(), Data.end(), Key);
      if (It == Data.end() || *It != Key) {
        Data.insert(It, Key);
      }
    }

    void emplace(uint64_t Key) {
      insert(Key);
    }

    void clear() noexcept {
      Data.clear();
      if (Data.capacity() > 256U) {
        fextl::vector<uint64_t>().swap(Data);
      }
    }

    SortedU64Set& operator=(std::initializer_list<uint64_t> Init) {
      clear();
      for (uint64_t Key : Init) {
        insert(Key);
      }
      return *this;
    }
  };

  struct DecodedBlockInformation final {
    uint64_t TotalInstructionCount;
    bool Is64BitMode {};
    fextl::vector<DecodedBlocks> Blocks;
    SortedU64Set EntryPoints;
    SortedU64Set CodePages; // Start addresses of all pages touching the block
  };

  Decoder(FEXCore::Core::InternalThreadState* Thread);
  bool CheckIfCacheable(FEXCore::Core::InternalThreadState&, const uint8_t* InstStream, uint64_t PC, uint64_t MaxInst);

  void SetupDecodeInstructionsAtEntry(FEXCore::Core::InternalThreadState* Thread, uint64_t PC, uint64_t MaxInst);
  void DecodeLoop(const uint8_t* InstStream, uint64_t GuestPause = 0);

  const DecodedBlockInformation* GetDecodedBlockInfo() const {
    return &BlockInfo;
  }

  void AddExtraCodePage(uint64_t Page) {
    BlockInfo.CodePages.insert(Page);
  }

  uint64_t DecodedMinAddress {};
  uint64_t DecodedMaxAddress {~0ULL};

  void SetExternalBranches(fextl::set<uint64_t>* v) {
    ExternalBranches = v;
  }

  void DelayedDisownBuffer() {
    PoolObject.DelayedDisownBuffer();
  }

  void ValidateDisownedOrFree() const {
    PoolObject.ValidateDisownedOrFree();
  }

  void ResetExecutableRangeCache() {
    ExecutableRangeBase = ExecutableRangeEnd = 0;
  }

private:
  // To pass any information from instruction prefixes
  // down into the actual instruction handling machinery.
  struct DecodedHeader {
    uint8_t vvvv; // Encoded operand in a VEX prefix.
    bool w;       // VEX.W bit.
    bool L;       // VEX.L bit (if set then 256 bit operation, if unset then scalar or 128-bit operation)
  };

  FEXCore::Core::InternalThreadState* Thread;
  FEXCore::Context::ContextImpl* CTX;

  FEX_CONFIG_OPT(EnableCodeCacheValidation, ENABLECODECACHEVALIDATION);

  DecodedBlockStatus DecodeInstructionImpl(uint64_t PC);
  DecodedBlockStatus DecodeInstruction(uint64_t PC);

  void BranchTargetInMultiblockRange();
  bool IsBranchMonoTailcall(uint64_t NumInstructions) const;
  bool InstCanContinue() const;

  void AddBranchTarget(uint64_t Target);

  void DetectDataMasks(uint64_t OpAddress, DecodedBlocks& Block);
  void PruneInlinedBranchDataMasks();

  // Check for the number of bytes that are able to be decoded as executable
  // Size: Returns Size if able to decode all bytes.
  // Negative: Number of bytes that failed to decode.
  int32_t CheckRangeExecutable(uint64_t Address, uint64_t Size);

  uint8_t ReadByte();
  std::optional<uint8_t> PeekByte(uint8_t Offset);
  std::pair<uint64_t, bool> ReadData(uint8_t Size);

  void SkipBytes(uint8_t Size) {
    InstructionSize += Size;
  }

  DecodedBlockStatus NormalOp(const FEXCore::X86Tables::X86InstInfo* Info, uint16_t Op, DecodedHeader Options = {});
  DecodedBlockStatus NormalOpHeader(const FEXCore::X86Tables::X86InstInfo* Info, uint16_t Op);

  void DecodeREXIfValid(int8_t ExpectedOffset = -1);

  static constexpr size_t DefaultDecodedBufferSize = 0x10000;
  FEXCore::X86Tables::DecodedInst* DecodedBuffer {};
  Utils::PoolBufferWithTimedRetirement<FEXCore::X86Tables::DecodedInst*, 5000, 500> PoolObject;
  size_t DecodedSize {};
  uint64_t TotalInstructions {};
  uint64_t CurrentCodePage {};
  bool EntryBlock {};
  bool FinalInstruction {};
  uint64_t MaxInst {};
  bool Paused {};
  int64_t BlockResume = -1;
  uint64_t PCOffset {};
  uint64_t BlockStartOffset {};
  bool EraseBlock {};

  uint8_t LastFieldReadOffset;
  uint8_t LastFieldReadSize;

  uint64_t ExecutableRangeBase {};
  uint64_t ExecutableRangeEnd {};
  bool ExecutableRangeWritable {};
  bool HitNonExecutableRange {};
  bool HitBadRelocation {};
#if defined(ARCHITECTURE_wasm64)
  bool HasInstructionFetchFaultAddress {};
  uint64_t InstructionFetchFaultAddress {};
  uint64_t CurrentGuestInstructionAddress {};
  uint64_t FetchBase {};
  uint32_t FetchLen {};
  uint8_t FetchBuf[256] {};
  bool FillFetchBuf(uint64_t Address, uint32_t MinLen);
#endif
  uint32_t HitBreakpoint {~0U};

  struct DecodeStream {
    // Original instruction stream RIP location.
    const uint8_t* InstStream;

    // Adjusted location for FEX actually decodes from.
    const uint8_t* AdjustedInstStream;
#if defined(ARCHITECTURE_wasm64)
    // True only for the synthetic Linux vsyscall instruction bytes.
    bool IsVSyscall {};
#endif

    DecodeStream& operator-=(size_t offset) noexcept {
#if defined(ARCHITECTURE_wasm64)
      if (InstStream != nullptr) {
        InstStream -= offset;
      }
      if (AdjustedInstStream != nullptr) {
        AdjustedInstStream -= offset;
      }
#else
      InstStream -= offset;
      AdjustedInstStream -= offset;
#endif
      return *this;
    }

    DecodeStream& operator+=(size_t offset) noexcept {
#if defined(ARCHITECTURE_wasm64)
      if (InstStream != nullptr) {
        InstStream += offset;
      }
      if (AdjustedInstStream != nullptr) {
        AdjustedInstStream += offset;
      }
#else
      InstStream += offset;
      AdjustedInstStream += offset;
#endif
      return *this;
    }
  };

#if defined(ARCHITECTURE_wasm64)
  void RecordInstructionFetchFaultAddress(uint64_t Address) noexcept {
    if (!HasInstructionFetchFaultAddress) {
      InstructionFetchFaultAddress = Address;
      HasInstructionFetchFaultAddress = true;
    }
  }
#endif

  DecodeStream InstStream;
  IR::OpSize GetGPROpSize() const {
    return BlockInfo.Is64BitMode ? IR::OpSize::i64Bit : IR::OpSize::i32Bit;
  }

  static constexpr size_t MAX_INST_SIZE = 15;
  uint8_t InstructionSize {};
  // Contains the full decoded instruction, unless it is a `Thunk` instruction.
  std::array<uint8_t, MAX_INST_SIZE> Instruction;
  uint8_t LastEscapePrefix {};
  FEXCore::X86Tables::DecodedInst* DecodeInst;

  // This is for multiblock data tracking
  uint64_t EntryPoint {};
  uint64_t MaxCondBranchForward {};
  uint64_t MaxCondBranchBackwards {~0ULL};
  uint64_t SectionMaxAddress {~0ULL};
  uint64_t SectionMinAddress {};
  uint64_t NextBlockStartAddress {~0ULL};

  struct FlatU64Set {
    struct Slot {
      uint64_t Key;
      uint32_t Gen;
    };

    fextl::vector<Slot> Slots;
    uint32_t Gen {1U};
    uint32_t Count {0U};

    static uint32_t Hash(uint64_t Key) noexcept {
      return static_cast<uint32_t>((Key * 11400714819323198485ULL) >> 32U);
    }

    void Grow() {
      const uint32_t NewCap = Slots.empty() ? 32U : static_cast<uint32_t>(Slots.size() * 2U);
      const uint32_t Mask = NewCap - 1U;
      fextl::vector<Slot> NewSlots(NewCap, Slot {0ULL, 0U});
      for (const auto& S : Slots) {
        if (S.Gen == Gen) {
          uint32_t Pos = Hash(S.Key) & Mask;
          while (NewSlots[Pos].Gen == 1U) {
            Pos = (Pos + 1U) & Mask;
          }
          NewSlots[Pos] = Slot {S.Key, 1U};
        }
      }
      Slots = std::move(NewSlots);
      Gen = 1U;
    }

    [[nodiscard]] bool contains(uint64_t Key) const noexcept {
      if (Slots.empty()) {
        return false;
      }
      const uint32_t Mask = static_cast<uint32_t>(Slots.size() - 1U);
      uint32_t Pos = Hash(Key) & Mask;
      while (Slots[Pos].Gen == Gen) {
        if (Slots[Pos].Key == Key) {
          return true;
        }
        Pos = (Pos + 1U) & Mask;
      }
      return false;
    }

    void insert(uint64_t Key) {
      if (Slots.empty() || (static_cast<size_t>(Count) + 1U) * 2U > Slots.size()) {
        Grow();
      }
      const uint32_t Mask = static_cast<uint32_t>(Slots.size() - 1U);
      uint32_t Pos = Hash(Key) & Mask;
      while (Slots[Pos].Gen == Gen) {
        if (Slots[Pos].Key == Key) {
          return;
        }
        Pos = (Pos + 1U) & Mask;
      }
      Slots[Pos] = Slot {Key, Gen};
      ++Count;
    }

    void emplace(uint64_t Key) {
      insert(Key);
    }

    void clear() {
      Count = 0U;
      if (Slots.capacity() > 8192U) {
        fextl::vector<Slot>().swap(Slots);
        Gen = 1U;
        return;
      }
      if (++Gen == 0U) {
        Gen = 1U;
        std::fill(Slots.begin(), Slots.end(), Slot {0ULL, 0U});
      }
    }
  };

  struct SortedU64Worklist {
    // Stored descending so the minimum RIP is always back() (O(1) pop/peek).
    fextl::vector<uint64_t> Data;

    [[nodiscard]] bool empty() const noexcept {
      return Data.empty();
    }

    [[nodiscard]] uint64_t Min() const noexcept {
      return Data.back();
    }

    uint64_t PopMin() noexcept {
      const uint64_t V = Data.back();
      Data.pop_back();
      return V;
    }

    void Insert(uint64_t V) {
      auto It = std::lower_bound(Data.begin(), Data.end(), V, std::greater<uint64_t> {});
      if (It == Data.end() || *It != V) {
        Data.insert(It, V);
      }
    }

    void Reset(uint64_t PC) {
      if (Data.capacity() > 4096U) {
        fextl::vector<uint64_t>().swap(Data);
      }
      Data.clear();
      Data.push_back(PC);
    }
  };

  DecodedBlockInformation BlockInfo;
  fextl::vector<uint64_t> CurrentBlockTargets;
  SortedU64Worklist BlocksToDecode;
  FlatU64Set VisitedBlocks;
  fextl::set<uint64_t>* ExternalBranches {nullptr};

  const fextl::robin_map<uint32_t, GuestRelocationType>* Relocations {nullptr};

  // ModRM rm decoding
  using DecodeModRMPtr = void (FEXCore::Frontend::Decoder::*)(X86Tables::DecodedOperand* Operand, X86Tables::ModRMDecoded ModRM);
  void DecodeModRM_16(X86Tables::DecodedOperand* Operand, X86Tables::ModRMDecoded ModRM);
  void DecodeModRM_64(X86Tables::DecodedOperand* Operand, X86Tables::ModRMDecoded ModRM);

  static constexpr std::array<DecodeModRMPtr, 2> DecodeModRMs_Disp {
    &FEXCore::Frontend::Decoder::DecodeModRM_64,
    &FEXCore::Frontend::Decoder::DecodeModRM_16,
  };

  const std::array<X86Tables::X86InstInfo, X86Tables::MAX_X87_TABLE_SIZE>* X87Table;

  const std::array<X86Tables::X86InstInfo, X86Tables::MAX_VEX_TABLE_SIZE>* VEXTable {};
  const std::array<X86Tables::X86InstInfo, X86Tables::MAX_VEX_GROUP_TABLE_SIZE>* VEXTableGroup {};

  const DecodeStream AdjustAddrForSpecialRegion(const uint8_t* _InstStream, uint64_t EntryPoint, uint64_t RIP);
};
} // namespace FEXCore::Frontend
