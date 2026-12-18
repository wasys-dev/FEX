// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/RiscV/OpcodeDispatcher.h"
#include "Interface/Core/Frontends/RiscV/Decoder.h"
#include "Interface/Core/Frontends/RiscV/Frontend.h"
#include "Interface/Core/Frontends/IRBlockBuilder.h"

#include "Interface/IR/IREmitter.h"

#include <FEXCore/IR/IR.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

namespace FEXCore::Frontend {

using namespace FEXCore::IR;
using namespace FEXCore::Frontend::RiscV;

namespace {
bool RVLeafInsnMayClobberRA(uint32_t Insn, bool IsCompressed) {
  if (IsCompressed) {
    const uint16_t Low = static_cast<uint16_t>(Insn);
    const uint32_t Q = Low & 3u;
    const uint32_t Funct3 = (Low >> 13) & 7u;
    if (Q == 1u && (Funct3 == 0u || Funct3 == 1u || Funct3 == 2u || Funct3 == 3u)) {
      return ((Low >> 7) & 0x1Fu) == 1u;
    }
    if (Q == 2u && (Funct3 == 0u || Funct3 == 2u || Funct3 == 3u || Funct3 == 4u)) {
      return ((Low >> 7) & 0x1Fu) == 1u;
    }
    return false;
  }
  const uint32_t Opcode = Insn & 0x7Fu;
  if (Opcode == 0x23u || Opcode == 0x27u || Opcode == 0x63u || Opcode == 0x0Fu) {
    return false;
  }
  return ((Insn >> 7) & 0x1Fu) == 1u;
}
} // namespace

bool EmitRiscVRegionToIR(IREmitter& Emitter,
                         const uint8_t* Code,
                         size_t CodeSize,
                         uint64_t BasePC,
                         uint64_t EntryPC,
                         uint32_t MaxInstructions,
                         bool Is64Bit,
                         uint32_t& OutDecodedInsns,
                         const RiscVSpeculativeCalleeHook* SpecHook) {
  OutDecodedInsns = 0;
  const OpSize XLen = Is64Bit ? OpSize::i64Bit : OpSize::i32Bit;

  std::vector<uint64_t> SortedStarts = DiscoverRVBlocks(Code, CodeSize, BasePC, EntryPC, MaxInstructions, Is64Bit, SpecHook);
  if (SortedStarts.empty()) return false;
  auto IRHeader = Emitter._IRHeader(Emitter.Invalid(), EntryPC, 0, MaxInstructions, 0, 0);
  std::map<uint64_t, Ref> BlockMap;
  Ref LastBlock = nullptr;
  for (uint64_t BPC : SortedStarts) {
    auto Block = Emitter.CreateCodeNode(BPC == EntryPC, static_cast<uint32_t>(BPC - EntryPC));
    Block.first->GuestBlockBoundary = true;
    BlockMap[BPC] = Block.Node;
    if (LastBlock) Emitter.LinkCodeBlocks(LastBlock, Block.Node);
    LastBlock = Block.Node;
  }
  IRHeader.first->Blocks = Emitter.WrapNode(BlockMap[EntryPC]);

  std::vector<std::pair<uint64_t, Ref>> DeferredExitBlocks;
  struct DeferredInlinedJALR {
    Ref InlineBlk;
    Ref FallbackBlk;
    uint32_t Rs1;
    uint64_t SpecTarget;
    uint64_t ReturnPC;
    std::vector<uint8_t> LeafBytes;
  };
  std::vector<DeferredInlinedJALR> DeferredInlinedJALRs;
  uint32_t InlinedJALRCount = 0;

  auto RecordLeafCodePages = [&](uint64_t Base, size_t ByteLen) {
    if (!SpecHook || !SpecHook->RecordCodePage || ByteLen == 0) {
      return;
    }
    const uint64_t FirstPage = Base & ~4095ULL;
    const uint64_t LastPage = (Base + ByteLen - 1ULL) & ~4095ULL;
    for (uint64_t Page = FirstPage; Page <= LastPage; Page += 4096ULL) {
      SpecHook->RecordCodePage(SpecHook->UserData, Page);
    }
  };

  auto GetOrCreateExitBlock = [&](uint64_t TargetPC) -> Ref {
    auto It = BlockMap.find(TargetPC);
    if (It != BlockMap.end()) return It->second;
    Ref SavedBlock = Emitter.GetCurrentBlock();
    Ref SavedCursor = Emitter.GetWriteCursor();
    auto ExitBlk = Emitter.CreateCodeNode(false, 0);
    Emitter.LinkCodeBlocks(LastBlock, ExitBlk.Node);
    LastBlock = ExitBlk.Node;
    BlockMap[TargetPC] = ExitBlk.Node;
    DeferredExitBlocks.push_back({TargetPC, ExitBlk.Node});
    if (SavedBlock) Emitter.SetCurrentCodeBlock(SavedBlock);
    Emitter.SetWriteCursor(SavedCursor);
    return ExitBlk.Node;
  };

  auto ReadRV = [&](IRBlockBuilder& B, uint32_t Reg, OpSize Sz) -> Ref {
    if (Reg == 0u) return B.Zero(Sz);
    return B.ReadGPR(Reg, Sz, false);
  };
  auto WriteRV = [&](IRBlockBuilder& B, uint32_t Reg, Ref Val, OpSize Sz) {
    if (Reg == 0u) return;
    if (Sz == OpSize::i32Bit && Is64Bit) {
      // RV64 *W instructions sign-extend 32-bit result to 64 bits
      Val = Emitter._Sbfe(OpSize::i64Bit, 32, 0, Val).Node;
      B.WriteGPR(Reg, Val, OpSize::i64Bit, false);
    } else {
      B.WriteGPR(Reg, Val, Sz, false);
    }
  };

  auto TryInlinePureLeafJALR = [&](IRBlockBuilder& B, uint32_t Rs1, uint64_t ReturnPC) -> bool {
    if (!SpecHook || !SpecHook->ReadGuestGPR || !SpecHook->ReadGuestCode || Rs1 <= 1u || Rs1 >= 32u ||
        InlinedJALRCount >= 2u || BlockMap.find(ReturnPC) == BlockMap.end()) {
      return false;
    }
    const uint64_t SpecTarget = SpecHook->ReadGuestGPR(SpecHook->UserData, Rs1);
    if (SpecTarget == 0 || (SpecTarget & 1ULL) != 0 || SpecTarget == EntryPC) {
      return false;
    }
    const int64_t Diff = static_cast<int64_t>(SpecTarget - EntryPC);
    if (Diff < -(1LL << 30) || Diff > (1LL << 30)) {
      return false;
    }

    std::vector<uint8_t> LeafBytes;
    LeafBytes.reserve(64);
    uint64_t ScanPC = SpecTarget;
    bool FoundRet = false;
    for (uint32_t Step = 0; Step < 16u; ++Step) {
      uint8_t Buf[4] {};
      if (!SpecHook->ReadGuestCode(SpecHook->UserData, ScanPC, Buf, 2)) {
        return false;
      }
      const uint16_t Low = static_cast<uint16_t>(Buf[0]) | (static_cast<uint16_t>(Buf[1]) << 8);
      if ((Low & 3u) != 3u) {
        const RVTerm T = ClassifyRV(Buf, 2, ScanPC, ScanPC, Is64Bit);
        if (T.IsTerm) {
          FoundRet = !LeafBytes.empty() && (Low == 0x8082u); // c.jr ra
          break;
        }
        if (RVLeafInsnMayClobberRA(Low, true)) {
          return false;
        }
        LeafBytes.push_back(Buf[0]);
        LeafBytes.push_back(Buf[1]);
        ScanPC += 2;
      } else {
        if (!SpecHook->ReadGuestCode(SpecHook->UserData, ScanPC, Buf, 4)) {
          return false;
        }
        const RVTerm T = ClassifyRV(Buf, 4, ScanPC, ScanPC, Is64Bit);
        const uint32_t W = static_cast<uint32_t>(Buf[0]) | (static_cast<uint32_t>(Buf[1]) << 8) |
                           (static_cast<uint32_t>(Buf[2]) << 16) | (static_cast<uint32_t>(Buf[3]) << 24);
        if (T.IsTerm) {
          FoundRet = !LeafBytes.empty() && (W == 0x00008067u); // ret (jalr x0, 0(ra))
          break;
        }
        if (RVLeafInsnMayClobberRA(W, false)) {
          return false;
        }
        LeafBytes.insert(LeafBytes.end(), Buf, Buf + 4);
        ScanPC += 4;
      }
    }
    if (!FoundRet) {
      return false;
    }

    RecordLeafCodePages(SpecTarget, LeafBytes.size() + 4);

    Ref Target = ReadRV(B, Rs1, XLen);
    WriteRV(B, 1u, B.Const(XLen, ReturnPC), XLen);
    B.FlushAll();

    Ref SavedBlock = Emitter.GetCurrentBlock();
    Ref SavedCursor = Emitter.GetWriteCursor();
    auto InlineBlk = Emitter.CreateCodeNode(false, 0);
    Emitter.LinkCodeBlocks(LastBlock, InlineBlk.Node);
    LastBlock = InlineBlk.Node;
    auto FallbackBlk = Emitter.CreateCodeNode(false, 0);
    Emitter.LinkCodeBlocks(LastBlock, FallbackBlk.Node);
    LastBlock = FallbackBlk.Node;
    if (SavedBlock) Emitter.SetCurrentCodeBlock(SavedBlock);
    Emitter.SetWriteCursor(SavedCursor);

    Emitter._CondJump(Target, B.Const(XLen, SpecTarget), InlineBlk.Node, FallbackBlk.Node, CondClass::EQ, XLen, false);
    DeferredInlinedJALRs.push_back({InlineBlk.Node, FallbackBlk.Node, Rs1, SpecTarget, ReturnPC, std::move(LeafBytes)});
    ++InlinedJALRCount;
    return true;
  };

  auto EmitBlockFromBuffer = [&](Ref BlockNode, uint64_t StartPC, const uint8_t* Buf, size_t BufSize, uint64_t BufBase,
                                 std::optional<uint64_t> LeafReturnPC) {
    Emitter.SetCurrentCodeBlock(BlockNode);
    IRBlockBuilder B(Emitter, XLen);
    B.ResetBlockCache();

    uint64_t PC = StartPC;
    bool Terminated = false;
    bool InInlineLeaf = false;
    uint64_t InlinedReturnPC = 0;
    uint32_t InlinedLeafCount = 0;

    auto IsPureLeafRV = [&](uint64_t Target) -> bool {
      if (Target < BufBase || Target + 2 > BufBase + BufSize) return false;
      uint64_t ScanPC = Target;
      bool HasBody = false;
      for (uint32_t Step = 0; Step < 16; ++Step) {
        RVTerm T = ClassifyRV(Buf, BufSize, BufBase, ScanPC, Is64Bit);
        if (T.IsTerm) {
          bool Ok = false;
          if (T.Len == 2) {
            uint16_t H = ReadU16(Buf, BufSize, BufBase, ScanPC, Ok);
            return HasBody && Ok && (H == 0x8082u); // c.jr ra
          }
          uint32_t W = ReadU32(Buf, BufSize, BufBase, ScanPC, Ok);
          return HasBody && Ok && (W == 0x00008067u); // ret (jalr x0, 0(ra))
        }
        HasBody = true;
        ScanPC += T.Len;
      }
      return false;
    };

    while (!Terminated) {
      bool Ok = false;
      uint16_t Low = ReadU16(Buf, BufSize, BufBase, PC, Ok);
      if (!Ok) {
        if (LeafReturnPC.has_value()) {
          B.FlushAll();
          Emitter._Jump(BlockMap[*LeafReturnPC]);
        } else {
          B.EmitExit(PC);
        }
        Terminated = true;
        break;
      }
      Emitter._GuestOpcode(static_cast<uint32_t>(PC - EntryPC));
      ++OutDecodedInsns;

      if ((Low & 3u) != 3u) {
        // Minimal RVC 16-bit decode
        uint32_t Q = Low & 3u;
        uint32_t Funct3 = (Low >> 13) & 7u;
        if (Q == 0u && Funct3 == 0u) { // C.ADDI4SPN
          uint32_t Imm = (((Low >> 7) & 0xFu) << 6) | (((Low >> 11) & 3u) << 4) |
                         (((Low >> 5) & 1u) << 3) | (((Low >> 6) & 1u) << 2);
          uint32_t Rd = 8u + ((Low >> 2) & 7u);
          WriteRV(B, Rd, Emitter._Add(XLen, ReadRV(B, 2u, XLen), B.Const(XLen, Imm)).Node, XLen);
        } else if (Q == 0u && Funct3 == 1u) { // C.FLD
          uint32_t Rs1 = 8u + ((Low >> 7) & 7u);
          uint32_t Frd = 8u + ((Low >> 2) & 7u);
          uint32_t Imm = (((Low >> 5) & 3u) << 6) | (((Low >> 10) & 7u) << 3);
          Ref OffNode = (Imm == 0u) ? Emitter.Invalid() : B.Const(XLen, Imm);
          B.WriteVec(Frd, Emitter._LoadMem(RegClass::FPR, OpSize::i64Bit, ReadRV(B, Rs1, XLen), OffNode, OpSize::i64Bit, MemOffsetType::SXTX, 1).Node);
        } else if (Q == 0u && Funct3 == 5u) { // C.FSD
          uint32_t Rs1 = 8u + ((Low >> 7) & 7u);
          uint32_t Frs2 = 8u + ((Low >> 2) & 7u);
          uint32_t Imm = (((Low >> 5) & 3u) << 6) | (((Low >> 10) & 7u) << 3);
          Ref OffNode = (Imm == 0u) ? Emitter.Invalid() : B.Const(XLen, Imm);
          Emitter._StoreMem(RegClass::FPR, OpSize::i64Bit, B.ReadVec(Frs2), ReadRV(B, Rs1, XLen), OffNode, OpSize::i64Bit, MemOffsetType::SXTX, 1);
        } else if (Q == 0u && (Funct3 == 2u || (Funct3 == 3u && Is64Bit))) { // C.LW / C.LD
          uint32_t Rs1 = 8u + ((Low >> 7) & 7u);
          uint32_t Rd = 8u + ((Low >> 2) & 7u);
          bool Is64Load = (Funct3 == 3u);
          uint32_t Imm = Is64Load
            ? ((((Low >> 5) & 3u) << 6) | (((Low >> 10) & 7u) << 3))
            : ((((Low >> 5) & 1u) << 6) | (((Low >> 10) & 7u) << 3) | (((Low >> 6) & 1u) << 2));
          OpSize MemSz = Is64Load ? OpSize::i64Bit : OpSize::i32Bit;
          Ref OffNode = (Imm == 0u) ? Emitter.Invalid() : B.Const(XLen, Imm);
          Ref Val = Emitter._LoadMem(RegClass::GPR, MemSz, ReadRV(B, Rs1, XLen), OffNode, MemSz, MemOffsetType::SXTX, 1).Node;
          WriteRV(B, Rd, Val, MemSz);
        } else if (Q == 0u && (Funct3 == 6u || (Funct3 == 7u && Is64Bit))) { // C.SW / C.SD
          uint32_t Rs1 = 8u + ((Low >> 7) & 7u);
          uint32_t Rs2 = 8u + ((Low >> 2) & 7u);
          bool Is64Store = (Funct3 == 7u);
          uint32_t Imm = Is64Store
            ? ((((Low >> 5) & 3u) << 6) | (((Low >> 10) & 7u) << 3))
            : ((((Low >> 5) & 1u) << 6) | (((Low >> 10) & 7u) << 3) | (((Low >> 6) & 1u) << 2));
          OpSize MemSz = Is64Store ? OpSize::i64Bit : OpSize::i32Bit;
          Ref OffNode = (Imm == 0u) ? Emitter.Invalid() : B.Const(XLen, Imm);
          Emitter._StoreMem(RegClass::GPR, MemSz, ReadRV(B, Rs2, MemSz), ReadRV(B, Rs1, XLen), OffNode, MemSz, MemOffsetType::SXTX, 1);
        } else if (Q == 1u && Funct3 == 0u) { // C.ADDI / C.NOP
          uint32_t Rd = (Low >> 7) & 0x1Fu;
          int64_t Imm = SignExtend((((Low >> 12) & 1u) << 5) | ((Low >> 2) & 0x1Fu), 6);
          if (Rd != 0u && Imm != 0) {
            WriteRV(B, Rd, Emitter._Add(XLen, ReadRV(B, Rd, XLen), B.Const(XLen, static_cast<uint64_t>(Imm))).Node, XLen);
          }
        } else if (Q == 1u && Funct3 == 2u) { // C.LI
          uint32_t Rd = (Low >> 7) & 0x1Fu;
          int64_t Imm = SignExtend((((Low >> 12) & 1u) << 5) | ((Low >> 2) & 0x1Fu), 6);
          WriteRV(B, Rd, B.Const(XLen, static_cast<uint64_t>(Imm)), XLen);
        } else if (Q == 1u && Funct3 == 1u && Is64Bit) { // C.ADDIW (RV64)
          uint32_t Rd = (Low >> 7) & 0x1Fu;
          int64_t Imm = SignExtend((((Low >> 12) & 1u) << 5) | ((Low >> 2) & 0x1Fu), 6);
          WriteRV(B, Rd, Emitter._Add(OpSize::i32Bit, ReadRV(B, Rd, OpSize::i32Bit), B.Const32(static_cast<uint32_t>(Imm))).Node, OpSize::i32Bit);
        } else if (Q == 1u && Funct3 == 3u) { // C.ADDI16SP / C.LUI
          uint32_t Rd = (Low >> 7) & 0x1Fu;
          if (Rd == 2u) {
            uint32_t Raw = (((Low >> 12) & 1u) << 9) | (((Low >> 3) & 3u) << 7) |
                           (((Low >> 5) & 1u) << 6) | (((Low >> 2) & 1u) << 5) | (((Low >> 6) & 1u) << 4);
            int64_t Imm = SignExtend(Raw, 10);
            WriteRV(B, 2u, Emitter._Add(XLen, ReadRV(B, 2u, XLen), B.Const(XLen, static_cast<uint64_t>(Imm))).Node, XLen);
          } else if (Rd != 0u) {
            uint32_t Raw = (((Low >> 12) & 1u) << 17) | (((Low >> 2) & 0x1Fu) << 12);
            int64_t Imm = SignExtend(Raw, 18);
            WriteRV(B, Rd, B.Const(XLen, static_cast<uint64_t>(Imm)), XLen);
          }
        } else if (Q == 1u && Funct3 == 4u) { // C.SRLI / C.SRAI / C.ANDI / C.SUB / C.XOR / C.OR / C.AND / C.SUBW / C.ADDW
          uint32_t Rd = 8u + ((Low >> 7) & 7u);
          uint32_t Op2 = (Low >> 10) & 3u;
          uint32_t Shamt = (((Low >> 12) & 1u) << 5) | ((Low >> 2) & 0x1Fu);
          if (Op2 == 0u) { // C.SRLI
            WriteRV(B, Rd, Emitter._Lshr(XLen, ReadRV(B, Rd, XLen), B.Const(XLen, Shamt)).Node, XLen);
          } else if (Op2 == 1u) { // C.SRAI
            WriteRV(B, Rd, Emitter._Ashr(XLen, ReadRV(B, Rd, XLen), B.Const(XLen, Shamt)).Node, XLen);
          } else if (Op2 == 2u) { // C.ANDI
            int64_t Imm = SignExtend(Shamt, 6);
            WriteRV(B, Rd, Emitter._And(XLen, ReadRV(B, Rd, XLen), B.Const(XLen, static_cast<uint64_t>(Imm))).Node, XLen);
          } else {
            uint32_t Rs2 = 8u + ((Low >> 2) & 7u);
            bool Bit12 = (Low >> 12) & 1u;
            uint32_t F2 = (Low >> 5) & 3u;
            if (!Bit12) {
              Ref S1 = ReadRV(B, Rd, XLen);
              Ref S2 = ReadRV(B, Rs2, XLen);
              Ref Res = (F2 == 0u) ? Emitter._Sub(XLen, S1, S2).Node
                      : (F2 == 1u) ? Emitter._Xor(XLen, S1, S2).Node
                      : (F2 == 2u) ? Emitter._Or(XLen, S1, S2).Node
                                   : Emitter._And(XLen, S1, S2).Node;
              WriteRV(B, Rd, Res, XLen);
            } else if (Is64Bit) {
              Ref S1 = ReadRV(B, Rd, OpSize::i32Bit);
              Ref S2 = ReadRV(B, Rs2, OpSize::i32Bit);
              if (F2 == 0u) WriteRV(B, Rd, Emitter._Sub(OpSize::i32Bit, S1, S2).Node, OpSize::i32Bit);
              else if (F2 == 1u) WriteRV(B, Rd, Emitter._Add(OpSize::i32Bit, S1, S2).Node, OpSize::i32Bit);
            }
          }
        } else if (Q == 1u && (Funct3 == 5u || (Funct3 == 1u && !Is64Bit))) { // C.J / C.JAL
          uint32_t Imm =
              (((Low >> 12) & 1u) << 11) | (((Low >> 11) & 1u) << 4) | (((Low >> 9) & 3u) << 8) |
              (((Low >> 8) & 1u) << 10) | (((Low >> 7) & 1u) << 6) | (((Low >> 6) & 1u) << 7) |
              (((Low >> 3) & 7u) << 1) | (((Low >> 2) & 1u) << 5);
          uint64_t Target = PC + static_cast<uint64_t>(SignExtend(Imm, 12));
          if (Funct3 == 1u) WriteRV(B, 1u, B.Const(XLen, PC + 2), XLen);
          B.FlushAll();
          auto It = BlockMap.find(Target);
          auto RetIt = BlockMap.find(PC + 2);
          if (Funct3 == 1u && Target == EntryPC && RetIt != BlockMap.end()) {
            Emitter._ExitFunction(XLen, B.Const(XLen, Target), IR::BranchHint::Call, B.Const(XLen, PC + 2), RetIt->second);
          } else if (It != BlockMap.end()) Emitter._Jump(It->second);
          else B.EmitExit(Target);
          Terminated = true; break;
        } else if (Q == 1u && (Funct3 == 6u || Funct3 == 7u)) { // C.BEQZ / C.BNEZ
          uint32_t Rs1 = 8u + ((Low >> 7) & 7u);
          uint32_t Imm =
              (((Low >> 12) & 1u) << 8) | (((Low >> 10) & 3u) << 3) | (((Low >> 5) & 3u) << 6) |
              (((Low >> 3) & 3u) << 1) | (((Low >> 2) & 1u) << 5);
          uint64_t Target = PC + static_cast<uint64_t>(SignExtend(Imm, 9));
          Ref Val = ReadRV(B, Rs1, XLen);
          B.FlushAll();
          Ref TBlk = GetOrCreateExitBlock(Target);
          Ref FBlk = GetOrCreateExitBlock(PC + 2);
          Emitter._CondJump(Val, B.Zero(XLen), TBlk, FBlk, Funct3 == 7u ? CondClass::NEQ : CondClass::EQ, XLen, false);
          Terminated = true; break;
        } else if (Q == 2u && Funct3 == 0u) { // C.SLLI
          uint32_t Rd = (Low >> 7) & 0x1Fu;
          uint32_t Shamt = (((Low >> 12) & 1u) << 5) | ((Low >> 2) & 0x1Fu);
          if (Rd != 0u) WriteRV(B, Rd, Emitter._Lshl(XLen, ReadRV(B, Rd, XLen), B.Const(XLen, Shamt)).Node, XLen);
        } else if (Q == 2u && Funct3 == 1u) { // C.FLDSP
          uint32_t Frd = (Low >> 7) & 0x1Fu;
          uint32_t Imm = (((Low >> 2) & 7u) << 6) | (((Low >> 12) & 1u) << 5) | (((Low >> 5) & 3u) << 3);
          Ref OffNode = (Imm == 0u) ? Emitter.Invalid() : B.Const(XLen, Imm);
          B.WriteVec(Frd, Emitter._LoadMem(RegClass::FPR, OpSize::i64Bit, ReadRV(B, 2u, XLen), OffNode, OpSize::i64Bit, MemOffsetType::SXTX, 1).Node);
        } else if (Q == 2u && Funct3 == 5u) { // C.FSDSP
          uint32_t Frs2 = (Low >> 2) & 0x1Fu;
          uint32_t Imm = (((Low >> 7) & 7u) << 6) | (((Low >> 10) & 7u) << 3);
          Ref OffNode = (Imm == 0u) ? Emitter.Invalid() : B.Const(XLen, Imm);
          Emitter._StoreMem(RegClass::FPR, OpSize::i64Bit, B.ReadVec(Frs2), ReadRV(B, 2u, XLen), OffNode, OpSize::i64Bit, MemOffsetType::SXTX, 1);
        } else if (Q == 2u && (Funct3 == 2u || (Funct3 == 3u && Is64Bit))) { // C.LWSP / C.LDSP
          uint32_t Rd = (Low >> 7) & 0x1Fu;
          bool Is64Load = (Funct3 == 3u);
          uint32_t Imm = Is64Load
            ? ((((Low >> 2) & 7u) << 6) | (((Low >> 12) & 1u) << 5) | (((Low >> 5) & 3u) << 3))
            : ((((Low >> 2) & 3u) << 6) | (((Low >> 12) & 1u) << 5) | (((Low >> 4) & 7u) << 2));
          OpSize MemSz = Is64Load ? OpSize::i64Bit : OpSize::i32Bit;
          Ref OffNode = (Imm == 0u) ? Emitter.Invalid() : B.Const(XLen, Imm);
          Ref Val = Emitter._LoadMem(RegClass::GPR, MemSz, ReadRV(B, 2u, XLen), OffNode, MemSz, MemOffsetType::SXTX, 1).Node;
          if (Rd != 0u) WriteRV(B, Rd, Val, MemSz);
        } else if (Q == 2u && (Funct3 == 6u || (Funct3 == 7u && Is64Bit))) { // C.SWSP / C.SDSP
          uint32_t Rs2 = (Low >> 2) & 0x1Fu;
          bool Is64Store = (Funct3 == 7u);
          uint32_t Imm = Is64Store
            ? ((((Low >> 7) & 7u) << 6) | (((Low >> 10) & 7u) << 3))
            : ((((Low >> 7) & 3u) << 6) | (((Low >> 9) & 0xFu) << 2));
          OpSize MemSz = Is64Store ? OpSize::i64Bit : OpSize::i32Bit;
          Ref OffNode = (Imm == 0u) ? Emitter.Invalid() : B.Const(XLen, Imm);
          Emitter._StoreMem(RegClass::GPR, MemSz, ReadRV(B, Rs2, MemSz), ReadRV(B, 2u, XLen), OffNode, MemSz, MemOffsetType::SXTX, 1);
        } else if (Q == 2u && Funct3 == 4u) { // C.MV / C.ADD / C.JR / C.JALR
          uint32_t Rs2 = (Low >> 2) & 0x1Fu;
          uint32_t Rd = (Low >> 7) & 0x1Fu;
          bool Bit12 = (Low >> 12) & 1u;
          if (Rs2 == 0u && Rd != 0u) {
            if (InInlineLeaf && !Bit12 && Rd == 1u) {
              InInlineLeaf = false;
              PC = InlinedReturnPC;
              if (BlockMap.count(PC)) {
                B.FlushAll();
                Emitter._Jump(BlockMap[PC]);
                Terminated = true;
              }
              continue;
            }
            if (!InInlineLeaf && !LeafReturnPC.has_value() && Bit12 && TryInlinePureLeafJALR(B, Rd, PC + 2)) {
              Terminated = true;
              break;
            }
            Ref Target = ReadRV(B, Rd, XLen);
            if (Bit12) WriteRV(B, 1u, B.Const(XLen, PC + 2), XLen);
            B.EmitDynamicExit(Target, (!Bit12 && Rd == 1u) ? IR::BranchHint::Return : (Bit12 ? IR::BranchHint::Call : IR::BranchHint::None));
            Terminated = true; break;
          } else if (Rs2 != 0u && Rd != 0u) {
            Ref S2 = ReadRV(B, Rs2, XLen);
            WriteRV(B, Rd, Bit12 ? Emitter._Add(XLen, ReadRV(B, Rd, XLen), S2).Node : S2, XLen);
          }
        }
        PC += 2;
      } else {
        uint32_t Insn = ReadU32(Buf, BufSize, BufBase, PC, Ok);
        if (!Ok) {
          if (LeafReturnPC.has_value()) {
            B.FlushAll();
            Emitter._Jump(BlockMap[*LeafReturnPC]);
          } else {
            B.EmitExit(PC);
          }
          Terminated = true;
          break;
        }
        uint32_t Opcode = Insn & 0x7Fu;
        uint32_t Rd = (Insn >> 7) & 0x1Fu;
        uint32_t Funct3 = (Insn >> 12) & 7u;
        uint32_t Rs1 = (Insn >> 15) & 0x1Fu;
        uint32_t Rs2 = (Insn >> 20) & 0x1Fu;
        uint32_t Funct7 = (Insn >> 25) & 0x7Fu;

        switch (Opcode) {
        case 0x37u: { // LUI
          int64_t Imm = SignExtend(Insn >> 12, 20) << 12;
          WriteRV(B, Rd, B.Const(XLen, static_cast<uint64_t>(Imm)), XLen);
          break;
        }
        case 0x17u: { // AUIPC
          int64_t Imm = SignExtend(Insn >> 12, 20) << 12;
          WriteRV(B, Rd, B.Const(XLen, PC + static_cast<uint64_t>(Imm)), XLen);
          break;
        }
        case 0x6Fu: { // JAL
          uint32_t Imm = (((Insn >> 31) & 1u) << 20) | (((Insn >> 12) & 0xFFu) << 12) |
                         (((Insn >> 20) & 1u) << 11) | (((Insn >> 21) & 0x3FFu) << 1);
          uint64_t Target = PC + static_cast<uint64_t>(SignExtend(Imm, 21));
          WriteRV(B, Rd, B.Const(XLen, PC + 4), XLen);
          if (Rd == 1u && !InInlineLeaf && InlinedLeafCount < 4 && Target != EntryPC && IsPureLeafRV(Target)) {
            InInlineLeaf = true;
            InlinedReturnPC = PC + 4;
            ++InlinedLeafCount;
            PC = Target;
            continue;
          }
          B.FlushAll();
          auto It = BlockMap.find(Target);
          auto RetIt = BlockMap.find(PC + 4);
          if (Rd == 1u && Target == EntryPC && RetIt != BlockMap.end()) {
            Emitter._ExitFunction(XLen, B.Const(XLen, Target), IR::BranchHint::Call, B.Const(XLen, PC + 4), RetIt->second);
          } else if (It != BlockMap.end()) Emitter._Jump(It->second);
          else B.EmitExit(Target);
          Terminated = true;
          break;
        }
        case 0x67u: { // JALR
          int64_t Imm = SignExtend(Insn >> 20, 12);
          if (InInlineLeaf && Rd == 0u && Rs1 == 1u && Imm == 0) {
            InInlineLeaf = false;
            PC = InlinedReturnPC;
            if (BlockMap.count(PC)) {
              B.FlushAll();
              Emitter._Jump(BlockMap[PC]);
              Terminated = true;
            }
            continue;
          }
          if (!InInlineLeaf && !LeafReturnPC.has_value() && Rd == 1u && Rs1 > 1u && Imm == 0 &&
              TryInlinePureLeafJALR(B, Rs1, PC + 4)) {
            Terminated = true;
            break;
          }
          Ref Base = ReadRV(B, Rs1, XLen);
          Ref Target = (Rd == 0u && Rs1 == 1u && Imm == 0)
            ? Base
            : Emitter._And(XLen,
                           (Imm == 0) ? Base : Emitter._Add(XLen, Base, B.Const(XLen, static_cast<uint64_t>(Imm))).Node,
                           B.Const(XLen, ~1ULL)).Node;
          WriteRV(B, Rd, B.Const(XLen, PC + 4), XLen);
          const IR::BranchHint Hint =
            (Rd == 0u && Rs1 == 1u && Imm == 0) ? IR::BranchHint::Return
            : (Rd == 1u) ? IR::BranchHint::Call
            : IR::BranchHint::None;
          B.EmitDynamicExit(Target, Hint);
          Terminated = true;
          break;
        }
        case 0x63u: { // BRANCH
          uint32_t Imm = (((Insn >> 31) & 1u) << 12) | (((Insn >> 7) & 1u) << 11) |
                         (((Insn >> 25) & 0x3Fu) << 5) | (((Insn >> 8) & 0xFu) << 1);
          uint64_t Target = PC + static_cast<uint64_t>(SignExtend(Imm, 13));
          CondClass CC = CondClass::EQ;
          switch (Funct3) {
          case 0: CC = CondClass::EQ; break;
          case 1: CC = CondClass::NEQ; break;
          case 4: CC = CondClass::SLT; break;
          case 5: CC = CondClass::SGE; break;
          case 6: CC = CondClass::ULT; break;
          case 7: CC = CondClass::UGE; break;
          default: break;
          }
          Ref S1 = ReadRV(B, Rs1, XLen);
          Ref S2 = ReadRV(B, Rs2, XLen);
          B.FlushAll();
          Ref TBlk = GetOrCreateExitBlock(Target);
          Ref FBlk = GetOrCreateExitBlock(PC + 4);
          Emitter._CondJump(S1, S2, TBlk, FBlk, CC, XLen, false);
          Terminated = true;
          break;
        }
        case 0x03u: { // LOAD
          int64_t Imm = SignExtend(Insn >> 20, 12);
          Ref Base = ReadRV(B, Rs1, XLen);
          Ref OffNode = (Imm == 0) ? Emitter.Invalid() : B.Const64(static_cast<uint64_t>(Imm));
          OpSize MemSz = (Funct3 == 0u || Funct3 == 4u) ? OpSize::i8Bit
                       : (Funct3 == 1u || Funct3 == 5u) ? OpSize::i16Bit
                       : (Funct3 == 2u || Funct3 == 6u) ? OpSize::i32Bit
                                                        : OpSize::i64Bit;
          Ref Val = Emitter._LoadMem(RegClass::GPR, MemSz, Base, OffNode, MemSz, MemOffsetType::SXTX, 1).Node;
          if (Funct3 == 0u) Val = Emitter._Sbfe(XLen, 8, 0, Val).Node;
          else if (Funct3 == 1u) Val = Emitter._Sbfe(XLen, 16, 0, Val).Node;
          else if (Funct3 == 2u && Is64Bit) Val = Emitter._Sbfe(XLen, 32, 0, Val).Node;
          WriteRV(B, Rd, Val, XLen);
          break;
        }
        case 0x23u: { // STORE
          int64_t Imm = SignExtend(((Insn >> 25) << 5) | Rd, 12);
          Ref Base = ReadRV(B, Rs1, XLen);
          Ref OffNode = (Imm == 0) ? Emitter.Invalid() : B.Const64(static_cast<uint64_t>(Imm));
          OpSize MemSz = (Funct3 == 0u) ? OpSize::i8Bit
                       : (Funct3 == 1u) ? OpSize::i16Bit
                       : (Funct3 == 2u) ? OpSize::i32Bit
                                        : OpSize::i64Bit;
          Emitter._StoreMem(RegClass::GPR, MemSz, ReadRV(B, Rs2, MemSz), Base, OffNode, MemSz, MemOffsetType::SXTX, 1);
          break;
        }
        case 0x13u:   // OP-IMM
        case 0x1Bu: { // OP-IMM-32
          bool IsW = (Opcode == 0x1Bu);
          OpSize OpSz = IsW ? OpSize::i32Bit : XLen;
          int64_t Imm = SignExtend(Insn >> 20, 12);
          Ref S1 = ReadRV(B, Rs1, OpSz);
          Ref Res = nullptr;
          switch (Funct3) {
          case 0:
            if (!IsW && Rs1 == 0u) Res = B.Const(OpSz, static_cast<uint64_t>(Imm));
            else if (!IsW && Imm == 0) Res = S1;
            else Res = Emitter._Add(OpSz, S1, B.Const(OpSz, static_cast<uint64_t>(Imm))).Node;
            break; // ADDI/ADDIW
          case 2: Res = Emitter._Select(OpSz, OpSz, CondClass::SLT, S1, B.Const(OpSz, static_cast<uint64_t>(Imm)), B.Const(OpSz, 1), B.Zero(OpSz)).Node; break; // SLTI
          case 3: Res = Emitter._Select(OpSz, OpSz, CondClass::ULT, S1, B.Const(OpSz, static_cast<uint64_t>(Imm)), B.Const(OpSz, 1), B.Zero(OpSz)).Node; break; // SLTIU
          case 4: Res = Emitter._Xor(OpSz, S1, B.Const(OpSz, static_cast<uint64_t>(Imm))).Node; break; // XORI
          case 6: Res = Emitter._Or(OpSz, S1, B.Const(OpSz, static_cast<uint64_t>(Imm))).Node; break;  // ORI
          case 7: Res = Emitter._And(OpSz, S1, B.Const(OpSz, static_cast<uint64_t>(Imm))).Node; break; // ANDI
          case 1: {
            uint32_t TopImm = Is64Bit ? (Insn >> 26) : ((Funct7 & 1u) ? 0xFFu : (Funct7 >> 1));
            uint32_t ShAmt = (Insn >> 20) & (Is64Bit ? 0x3Fu : 0x1Fu);
            if (IsW && Is64Bit && (Funct7 >> 1) == 0x02u) { // Zba: SLLI.UW
              uint32_t Shamt = (Insn >> 20) & 0x3Fu;
              Ref Z1 = Emitter._Bfe(OpSize::i64Bit, 32, 0, ReadRV(B, Rs1, OpSize::i64Bit)).Node;
              Ref Shifted = (Shamt == 0u) ? Z1 : Emitter._Lshl(OpSize::i64Bit, Z1, B.Const64(Shamt)).Node;
              WriteRV(B, Rd, Shifted, OpSize::i64Bit);
            } else if (!IsW && (TopImm == 0x0Au || TopImm == 0x12u || TopImm == 0x1Au)) { // Zbs: BSETI/BCLRI/BINVI
              uint64_t Mask = 1ULL << ShAmt;
              if (TopImm == 0x0Au) Res = Emitter._Or(OpSz, S1, B.Const(OpSz, Mask)).Node;
              else if (TopImm == 0x12u) Res = Emitter._And(OpSz, S1, B.Const(OpSz, ~Mask)).Node;
              else Res = Emitter._Xor(OpSz, S1, B.Const(OpSz, Mask)).Node;
            } else if (Funct7 == 0x30u) { // Zbb: CLZ/CTZ/CPOP/SEXT.B/SEXT.H
              if (Rs2 == 0u) Res = Emitter._CountLeadingZeroes(OpSz, S1).Node;
              else if (Rs2 == 1u) Res = Emitter._FindTrailingZeroes(OpSz, S1).Node;
              else if (Rs2 == 2u) Res = Emitter._Popcount(OpSz, S1).Node;
              else if (!IsW && Rs2 == 4u) Res = Emitter._Sbfe(OpSz, 8, 0, S1).Node;
              else if (!IsW && Rs2 == 5u) Res = Emitter._Sbfe(OpSz, 16, 0, S1).Node;
            } else {
              Res = Emitter._Lshl(OpSz, S1, B.Const(OpSz, (Insn >> 20) & (IsW || !Is64Bit ? 0x1Fu : 0x3Fu))).Node; // SLLI
            }
            break;
          }
          case 5: {
            uint32_t TopImm = Is64Bit ? (Insn >> 26) : ((Funct7 & 1u) ? 0xFFu : (Funct7 >> 1));
            uint32_t ShAmt = (Insn >> 20) & (IsW || !Is64Bit ? 0x1Fu : 0x3Fu);
            if ((Insn >> 26) == 0x18u && (!IsW || Funct7 == 0x30u)) { // Zbb: RORI / RORIW
              Res = Emitter._Ror(OpSz, S1, B.Const(OpSz, ShAmt)).Node;
            } else if (!IsW && ((Is64Bit && (Insn >> 20) == 0x6B8u) || (!Is64Bit && (Insn >> 20) == 0x698u))) { // Zbb: REV8
              Res = Emitter._Rev(OpSz, S1).Node;
            } else if (!IsW && TopImm == 0x12u) { // Zbs: BEXTI
              Res = Emitter._Bfe(OpSz, 1, static_cast<uint8_t>(ShAmt), S1).Node;
            } else {
              bool Arith = (Insn >> 30) & 1u;
              Res = Arith ? Emitter._Ashr(OpSz, S1, B.Const(OpSz, ShAmt)).Node
                          : Emitter._Lshr(OpSz, S1, B.Const(OpSz, ShAmt)).Node;
            }
            break;
          }
          }
          if (Res) WriteRV(B, Rd, Res, OpSz);
          break;
        }
        case 0x33u:   // OP
        case 0x3Bu: { // OP-32
          bool IsW = (Opcode == 0x3Bu);
          OpSize OpSz = IsW ? OpSize::i32Bit : XLen;
          Ref S1 = ReadRV(B, Rs1, OpSz);
          Ref S2 = ReadRV(B, Rs2, OpSz);
          Ref Res = nullptr;
          if (Funct7 == 0x01u) { // M extension
            switch (Funct3) {
            case 0: Res = Emitter._Mul(OpSz, S1, S2).Node; break;
            case 1: Res = Emitter._MulH(OpSz, S1, S2).Node; break;
            case 3: Res = Emitter._UMulH(OpSz, S1, S2).Node; break;
            case 4: { // DIV
              Ref Q = Emitter._AllocateGPR(true).Node;
              Ref R = Emitter._AllocateGPR(true).Node;
              Emitter._Div(OpSz, S1, Emitter.Invalid(), S2, Q, R);
              Res = Q;
              break;
            }
            case 5: { // DIVU
              Ref Q = Emitter._AllocateGPR(true).Node;
              Ref R = Emitter._AllocateGPR(true).Node;
              Emitter._UDiv(OpSz, S1, Emitter.Invalid(), S2, Q, R);
              Res = Q;
              break;
            }
            case 6: { // REM
              Ref Q = Emitter._AllocateGPR(true).Node;
              Ref R = Emitter._AllocateGPR(true).Node;
              Emitter._Div(OpSz, S1, Emitter.Invalid(), S2, Q, R);
              Res = R;
              break;
            }
            case 7: { // REMU
              Ref Q = Emitter._AllocateGPR(true).Node;
              Ref R = Emitter._AllocateGPR(true).Node;
              Emitter._UDiv(OpSz, S1, Emitter.Invalid(), S2, Q, R);
              Res = R;
              break;
            }
            default: break;
            }
          } else if (IsW && Is64Bit && ((Funct7 == 0x04u && Funct3 == 0u) ||
                     (Funct7 == 0x10u && (Funct3 == 2u || Funct3 == 4u || Funct3 == 6u)))) { // Zba: ADD.UW / SH{1,2,3}ADD.UW
            Ref Z1 = Emitter._Bfe(OpSize::i64Bit, 32, 0, ReadRV(B, Rs1, OpSize::i64Bit)).Node;
            Ref FullS2 = ReadRV(B, Rs2, OpSize::i64Bit);
            Ref Out = (Funct7 == 0x04u)
              ? Emitter._Add(OpSize::i64Bit, FullS2, Z1).Node
              : Emitter._AddShift(OpSize::i64Bit, FullS2, Z1, ShiftType::LSL, static_cast<uint8_t>(Funct3 >> 1)).Node;
            WriteRV(B, Rd, Out, OpSize::i64Bit);
          } else if (!IsW && Funct7 == 0x10u && (Funct3 == 2u || Funct3 == 4u || Funct3 == 6u)) { // Zba: SH{1,2,3}ADD
            Res = Emitter._AddShift(OpSz, S2, S1, ShiftType::LSL, static_cast<uint8_t>(Funct3 >> 1)).Node;
          } else if (Funct7 == 0x05u) { // Zbb: MIN/MINU/MAX/MAXU
            switch (Funct3) {
            case 4: Res = Emitter._Select(OpSz, OpSz, CondClass::SLT, S1, S2, S1, S2).Node; break;
            case 5: Res = Emitter._Select(OpSz, OpSz, CondClass::ULT, S1, S2, S1, S2).Node; break;
            case 6: Res = Emitter._Select(OpSz, OpSz, CondClass::SGT, S1, S2, S1, S2).Node; break;
            case 7: Res = Emitter._Select(OpSz, OpSz, CondClass::UGT, S1, S2, S1, S2).Node; break;
            default: break;
            }
          } else if (Funct7 == 0x04u && Funct3 == 4u && Rs2 == 0u && (!Is64Bit || IsW)) { // Zbb: ZEXT.H
            Res = Emitter._Bfe(OpSz, 16, 0, S1).Node;
          } else if (Funct7 == 0x20u && (Funct3 == 4u || Funct3 == 6u || Funct3 == 7u)) { // Zbb: XNOR/ORN/ANDN
            if (Funct3 == 7u) Res = Emitter._Andn(OpSz, S1, S2).Node;
            else if (Funct3 == 6u) Res = Emitter._Or(OpSz, S1, Emitter._Not(OpSz, S2).Node).Node;
            else Res = Emitter._Not(OpSz, Emitter._Xor(OpSz, S1, S2).Node).Node;
          } else if (Funct7 == 0x30u && (Funct3 == 1u || Funct3 == 5u)) { // Zbb: ROL/ROR/ROLW/RORW
            if (Funct3 == 5u) {
              Res = Emitter._Ror(OpSz, S1, S2).Node;
            } else {
              uint32_t Bits = (OpSz == OpSize::i64Bit) ? 64u : 32u;
              Res = Emitter._Ror(OpSz, S1, Emitter._Sub(OpSz, B.Const(OpSz, Bits), S2).Node).Node;
            }
          } else if (!IsW && ((Funct7 == 0x14u && Funct3 == 1u) ||
                              (Funct7 == 0x24u && (Funct3 == 1u || Funct3 == 5u)) ||
                              (Funct7 == 0x34u && Funct3 == 1u))) { // Zbs: BSET/BCLR/BINV/BEXT
            if (Funct7 == 0x24u && Funct3 == 5u) { // BEXT
              Res = Emitter._And(OpSz, Emitter._Lshr(OpSz, S1, S2).Node, B.Const(OpSz, 1)).Node;
            } else {
              Ref BitMask = Emitter._Lshl(OpSz, B.Const(OpSz, 1), S2).Node;
              if (Funct7 == 0x14u) Res = Emitter._Or(OpSz, S1, BitMask).Node;
              else if (Funct7 == 0x24u) Res = Emitter._Andn(OpSz, S1, BitMask).Node;
              else Res = Emitter._Xor(OpSz, S1, BitMask).Node;
            }
          } else {
            switch (Funct3) {
            case 0: Res = (Funct7 & 0x20u) ? Emitter._Sub(OpSz, S1, S2).Node : Emitter._Add(OpSz, S1, S2).Node; break;
            case 1: Res = Emitter._Lshl(OpSz, S1, S2).Node; break;
            case 2: Res = Emitter._Select(OpSz, OpSz, CondClass::SLT, S1, S2, B.Const(OpSz, 1), B.Zero(OpSz)).Node; break;
            case 3: Res = Emitter._Select(OpSz, OpSz, CondClass::ULT, S1, S2, B.Const(OpSz, 1), B.Zero(OpSz)).Node; break;
            case 4: Res = Emitter._Xor(OpSz, S1, S2).Node; break;
            case 5: Res = (Funct7 & 0x20u) ? Emitter._Ashr(OpSz, S1, S2).Node : Emitter._Lshr(OpSz, S1, S2).Node; break;
            case 6: Res = Emitter._Or(OpSz, S1, S2).Node; break;
            case 7: Res = Emitter._And(OpSz, S1, S2).Node; break;
            }
          }
          if (Res) WriteRV(B, Rd, Res, OpSz);
          break;
        }
        case 0x2Fu: { // AMO (Atomics + LR/SC)
          OpSize MemSz = (Funct3 == 3u) ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Funct5 = (Insn >> 27) & 0x1Fu;
          Ref Addr = ReadRV(B, Rs1, XLen);
          Ref Val = ReadRV(B, Rs2, MemSz);
          Ref Old = nullptr;
          if (Funct5 == 0x00u) Old = Emitter._AtomicFetchAdd(MemSz, Val, Addr).Node;
          else if (Funct5 == 0x01u) Old = Emitter._AtomicSwap(MemSz, Val, Addr).Node;
          else if (Funct5 == 0x02u) { // LR.W / LR.D
            Emitter._Fence(FenceType::LoadStore);
            Old = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
          } else if (Funct5 == 0x03u) { // SC.W / SC.D
            Emitter._Fence(FenceType::LoadStore);
            Emitter._StoreMem(RegClass::GPR, MemSz, Val, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1);
            Emitter._Fence(FenceType::LoadStore);
            Old = B.Zero(MemSz);
          } else if (Funct5 == 0x04u) Old = Emitter._AtomicFetchXor(MemSz, Val, Addr).Node;
          else if (Funct5 == 0x08u) Old = Emitter._AtomicFetchOr(MemSz, Val, Addr).Node;
          else if (Funct5 == 0x0Cu) Old = Emitter._AtomicFetchAnd(MemSz, Val, Addr).Node;
          else if (Funct5 == 0x10u || Funct5 == 0x14u || Funct5 == 0x18u || Funct5 == 0x1Cu) {
            CondClass CC = (Funct5 == 0x10u) ? CondClass::SLT
                         : (Funct5 == 0x14u) ? CondClass::SGT
                         : (Funct5 == 0x18u) ? CondClass::ULT
                                             : CondClass::UGT;
            Ref Cur = Emitter._LoadMemTSO(RegClass::GPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
            Ref Des = Emitter._Select(MemSz, MemSz, CC, Cur, Val, Cur, Val).Node;
            Old = Emitter._CAS(MemSz, Cur, Des, Addr).Node;
          }
          if (Old) WriteRV(B, Rd, Old, MemSz);
          break;
        }
        case 0x07u: { // FLW / FLD
          OpSize MemSz = (Funct3 == 3u) ? OpSize::i64Bit : OpSize::i32Bit;
          int64_t Imm = SignExtend(Insn >> 20, 12);
          Ref OffNode = (Imm == 0) ? Emitter.Invalid() : B.Const64(static_cast<uint64_t>(Imm));
          B.WriteVec(Rd, Emitter._LoadMem(RegClass::FPR, MemSz, ReadRV(B, Rs1, XLen), OffNode, MemSz, MemOffsetType::SXTX, 1).Node);
          break;
        }
        case 0x27u: { // FSW / FSD
          OpSize MemSz = (Funct3 == 3u) ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Imm = (((Insn >> 25) & 0x7Fu) << 5) | ((Insn >> 7) & 0x1Fu);
          int64_t Imm64 = SignExtend(Imm, 12);
          Ref OffNode = (Imm64 == 0) ? Emitter.Invalid() : B.Const64(static_cast<uint64_t>(Imm64));
          Emitter._StoreMem(RegClass::FPR, MemSz, B.ReadVec(Rs2), ReadRV(B, Rs1, XLen), OffNode, MemSz, MemOffsetType::SXTX, 1);
          break;
        }
        case 0x43u: // FMADD.S/D
        case 0x47u: // FMSUB.S/D
        case 0x4Bu: // FNMSUB.S/D
        case 0x4Fu: { // FNMADD.S/D
          uint32_t Fmt = (Insn >> 25) & 3u;
          if (Fmt <= 1u) {
            OpSize FpSz = (Fmt == 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            uint32_t Rs3 = (Insn >> 27) & 31u;
            Ref Prod = Emitter._VFMulScalarInsert(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), B.ReadVec(Rs2), true).Node;
            Ref V3 = B.ReadVec(Rs3);
            if (Opcode == 0x4Bu || Opcode == 0x4Fu) {
              Prod = Emitter._VFNeg(OpSize::i128Bit, FpSz, Prod).Node;
            }
            if (Opcode == 0x47u || Opcode == 0x4Fu) {
              V3 = Emitter._VFNeg(OpSize::i128Bit, FpSz, V3).Node;
            }
            B.WriteVec(Rd, Emitter._VFAddScalarInsert(OpSize::i128Bit, FpSz, Prod, V3, true).Node);
          }
          break;
        }
        case 0x53u: { // OP-FP (F/D)
          uint32_t Fmt = Funct7 & 3u;
          OpSize FpSz = (Fmt == 1u) ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Top5 = Funct7 >> 2;
          if (Fmt <= 1u) {
            if (Top5 == 0x00u) B.WriteVec(Rd, Emitter._VFAddScalarInsert(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), B.ReadVec(Rs2), true).Node);
            else if (Top5 == 0x01u) B.WriteVec(Rd, Emitter._VFSubScalarInsert(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), B.ReadVec(Rs2), true).Node);
            else if (Top5 == 0x02u) B.WriteVec(Rd, Emitter._VFMulScalarInsert(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), B.ReadVec(Rs2), true).Node);
            else if (Top5 == 0x03u) B.WriteVec(Rd, Emitter._VFDivScalarInsert(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), B.ReadVec(Rs2), true).Node);
            else if (Top5 == 0x04u && Funct3 <= 2u) { // FSGNJ / FSGNJN / FSGNJX
              uint64_t SignMask = (FpSz == OpSize::i64Bit) ? (1ULL << 63) : (1ULL << 31);
              Ref B1 = Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), 0).Node;
              Ref B2 = Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, B.ReadVec(Rs2), 0).Node;
              Ref Mag1 = Emitter._And(FpSz, B1, B.Const(FpSz, ~SignMask)).Node;
              Ref Sign2 = Emitter._And(FpSz, B2, B.Const(FpSz, SignMask)).Node;
              Ref SignRes = Sign2;
              if (Funct3 == 1u) {
                SignRes = Emitter._Xor(FpSz, Sign2, B.Const(FpSz, SignMask)).Node;
              } else if (Funct3 == 2u) {
                Ref Sign1 = Emitter._And(FpSz, B1, B.Const(FpSz, SignMask)).Node;
                SignRes = Emitter._Xor(FpSz, Sign1, Sign2).Node;
              }
              Ref ResBits = Emitter._Or(FpSz, Mag1, SignRes).Node;
              Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
              B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, ResBits).Node);
            } else if (Top5 == 0x05u && Funct3 <= 1u) { // FMIN / FMAX
              Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
              Ref Raw = (Funct3 == 0u)
                          ? Emitter._VFMinScalarInsert(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), B.ReadVec(Rs2), true).Node
                          : Emitter._VFMaxScalarInsert(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), B.ReadVec(Rs2), true).Node;
              Ref Lane0 = Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, Raw, 0).Node;
              B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, Lane0).Node);
            } else if (Top5 == 0x08u) { // FCVT.S.D / FCVT.D.S
              if (Fmt == 0u && Rs2 == 1u) {
                B.WriteVec(Rd, Emitter._Float_FToF(OpSize::i32Bit, OpSize::i64Bit, B.ReadVec(Rs1), true).Node);
              } else if (Fmt == 1u && Rs2 == 0u) {
                B.WriteVec(Rd, Emitter._Float_FToF(OpSize::i64Bit, OpSize::i32Bit, B.ReadVec(Rs1), true).Node);
              }
            } else if (Top5 == 0x0Bu) B.WriteVec(Rd, Emitter._VFSqrtScalarInsert(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), B.ReadVec(Rs1), true).Node);
            else if (Top5 == 0x14u && Funct3 <= 2u) { // FLE / FLT / FEQ
              Ref V1 = B.ReadVec(Rs1);
              Ref V2 = B.ReadVec(Rs2);
              Ref MaskVec = (Funct3 == 0u) ? Emitter._VFCMPLE(OpSize::i128Bit, FpSz, V1, V2).Node
                          : (Funct3 == 1u) ? Emitter._VFCMPLT(OpSize::i128Bit, FpSz, V1, V2).Node
                                           : Emitter._VFCMPEQ(OpSize::i128Bit, FpSz, V1, V2).Node;
              Ref Mask32 = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i32Bit, MaskVec, 0).Node;
              Ref Bit = Emitter._And(OpSize::i32Bit, Mask32, B.Const32(1u)).Node;
              WriteRV(B, Rd, Bit, OpSize::i32Bit);
            } else if (Top5 == 0x18u && (Rs2 == 0u || (Rs2 == 2u && Is64Bit))) { // FCVT.W.{S,D} / FCVT.L.{S,D}
              OpSize IntSz = (Rs2 == 2u) ? OpSize::i64Bit : OpSize::i32Bit;
              Ref V1 = B.ReadVec(Rs1);
              Ref Val = (Funct3 == 1u)
                          ? Emitter._Float_ToGPR_ZS(IntSz, FpSz, V1, true).Node
                          : Emitter._Float_ToGPR_S(IntSz, FpSz, V1, true).Node;
              if (Rs2 == 0u && Is64Bit) {
                Val = Emitter._Sbfe(OpSize::i64Bit, 32, 0, Val).Node;
              }
              WriteRV(B, Rd, Val, XLen);
            } else if (Top5 == 0x1Au && (Rs2 == 0u || (Rs2 == 2u && Is64Bit))) { // FCVT.{S,D}.W / FCVT.{S,D}.L
              OpSize IntSz = (Rs2 == 2u) ? OpSize::i64Bit : OpSize::i32Bit;
              B.WriteVec(Rd, Emitter._Float_FromGPR_S(FpSz, IntSz, ReadRV(B, Rs1, IntSz)).Node);
            } else if (Top5 == 0x1Cu && Funct3 == 0u && (FpSz == OpSize::i32Bit || Is64Bit)) { // FMV.X.W / FMV.X.D
              WriteRV(B, Rd, Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, B.ReadVec(Rs1), 0).Node, FpSz);
            } else if (Top5 == 0x1Eu && Funct3 == 0u && (FpSz == OpSize::i32Bit || Is64Bit)) { // FMV.W.X / FMV.D.X
              B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node, ReadRV(B, Rs1, FpSz)).Node);
            }
          }
          break;
        }
        case 0x0Fu: // FENCE
          Emitter._Fence(FenceType::LoadStore);
          break;
        case 0x73u: { // SYSTEM: ECALL
          if (Funct3 == 0u && (Insn >> 20) == 0u) {
            Emitter._StoreContextGPR(OpSize::i64Bit, B.ZeroExtend64(ReadRV(B, 17u, XLen)), CPUStateOffsets::SyscallNr);
            for (uint32_t A = 0; A < 6; ++A) {
              Emitter._StoreContextGPR(OpSize::i64Bit, B.ZeroExtend64(ReadRV(B, 10u + A, XLen)), CPUStateOffsets::SyscallArgOffset(A));
            }
            Emitter._StoreContextGPR(OpSize::i64Bit, B.Const64(PC + 4), CPUStateOffsets::RIP);
            B.FlushAll();
            Emitter._Syscall();
            Terminated = true;
          }
          break;
        }
        default:
          break;
        }

        if (Terminated) break;
        PC += 4;
      }

      if (!InInlineLeaf && !LeafReturnPC.has_value() && BlockMap.count(PC)) {
        B.FlushAll();
        Emitter._Jump(BlockMap[PC]);
        Terminated = true;
      }
    }
  };

  for (uint64_t StartPC : SortedStarts) {
    EmitBlockFromBuffer(BlockMap[StartPC], StartPC, Code, CodeSize, BasePC, std::nullopt);
  }

  for (const auto& Entry : DeferredInlinedJALRs) {
    Emitter.SetCurrentCodeBlock(Entry.FallbackBlk);
    {
      IRBlockBuilder B(Emitter, XLen);
      B.ResetBlockCache();
      B.EmitDynamicExit(ReadRV(B, Entry.Rs1, XLen), IR::BranchHint::Call);
    }
    EmitBlockFromBuffer(Entry.InlineBlk, Entry.SpecTarget, Entry.LeafBytes.data(), Entry.LeafBytes.size(),
                        Entry.SpecTarget, Entry.ReturnPC);
  }

  for (const auto& [TargetPC, ExitBlk] : DeferredExitBlocks) {
    Emitter.SetCurrentCodeBlock(ExitBlk);
    IRBlockBuilder B(Emitter, XLen);
    B.EmitExit(TargetPC);
  }

  return true;
}

} // namespace FEXCore::Frontend
