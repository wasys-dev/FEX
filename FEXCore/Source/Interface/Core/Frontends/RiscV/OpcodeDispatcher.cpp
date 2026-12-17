// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/IRBlockBuilder.h"
#include "Interface/Core/Frontends/GuestFrontend.h"

#include "Interface/IR/IREmitter.h"

#include <FEXCore/IR/IR.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <queue>
#include <set>
#include <vector>

namespace FEXCore::Frontend {
namespace {

using namespace FEXCore::IR;

inline uint16_t ReadU16(const uint8_t* Code, size_t CodeSize, uint64_t BasePC, uint64_t PC, bool& Ok) {
  if (PC < BasePC || PC + 2 > BasePC + CodeSize) {
    Ok = false;
    return 0;
  }
  uint16_t Val = 0;
  std::memcpy(&Val, Code + (PC - BasePC), 2);
  Ok = true;
  return Val;
}

inline uint32_t ReadU32(const uint8_t* Code, size_t CodeSize, uint64_t BasePC, uint64_t PC, bool& Ok) {
  if (PC < BasePC || PC + 4 > BasePC + CodeSize) {
    Ok = false;
    return 0;
  }
  uint32_t Val = 0;
  std::memcpy(&Val, Code + (PC - BasePC), 4);
  Ok = true;
  return Val;
}

inline int64_t SignExtend(uint64_t Val, unsigned Bits) {
  const unsigned Shift = 64u - Bits;
  return static_cast<int64_t>(Val << Shift) >> Shift;
}

struct RVTerm {
  uint32_t Len {4};
  bool IsTerm {false};
  bool HasTarget {false};
  bool HasFallthrough {false};
  uint64_t TargetPC {0};
};

RVTerm ClassifyRV(const uint8_t* Code, size_t CodeSize, uint64_t BasePC, uint64_t PC) {
  RVTerm T {};
  bool Ok = false;
  uint16_t Low = ReadU16(Code, CodeSize, BasePC, PC, Ok);
  if (!Ok) { T.IsTerm = true; return T; }

  if ((Low & 3u) != 3u) { // 16-bit RVC
    T.Len = 2;
    uint32_t Q = Low & 3u;
    uint32_t Funct3 = (Low >> 13) & 7u;
    if (Q == 1u && (Funct3 == 5u || Funct3 == 1u)) { // C.J / C.JAL
      uint32_t Imm =
          (((Low >> 12) & 1u) << 11) | (((Low >> 11) & 1u) << 4) | (((Low >> 9) & 3u) << 8) |
          (((Low >> 8) & 1u) << 10) | (((Low >> 7) & 1u) << 6) | (((Low >> 6) & 1u) << 7) |
          (((Low >> 3) & 7u) << 1) | (((Low >> 2) & 1u) << 5);
      T.IsTerm = true; T.HasTarget = true;
      T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Imm, 12));
      return T;
    }
    if (Q == 1u && (Funct3 == 6u || Funct3 == 7u)) { // C.BEQZ / C.BNEZ
      uint32_t Imm =
          (((Low >> 12) & 1u) << 8) | (((Low >> 10) & 3u) << 3) | (((Low >> 5) & 3u) << 6) |
          (((Low >> 3) & 3u) << 1) | (((Low >> 2) & 1u) << 5);
      T.IsTerm = true; T.HasTarget = true; T.HasFallthrough = true;
      T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Imm, 9));
      return T;
    }
    if (Q == 2u && Funct3 == 4u && ((Low >> 2) & 0x1Fu) == 0u) { // C.JR / C.JALR / C.EBREAK
      T.IsTerm = true;
      return T;
    }
    return T;
  }

  T.Len = 4;
  uint32_t Insn = ReadU32(Code, CodeSize, BasePC, PC, Ok);
  if (!Ok) { T.IsTerm = true; return T; }
  uint32_t Opcode = Insn & 0x7Fu;
  if (Opcode == 0x6Fu) { // JAL
    uint32_t Imm = (((Insn >> 31) & 1u) << 20) | (((Insn >> 12) & 0xFFu) << 12) |
                   (((Insn >> 20) & 1u) << 11) | (((Insn >> 21) & 0x3FFu) << 1);
    T.IsTerm = true; T.HasTarget = true;
    T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Imm, 21));
    return T;
  }
  if (Opcode == 0x67u || Opcode == 0x73u) { // JALR / ECALL
    T.IsTerm = true;
    return T;
  }
  if (Opcode == 0x63u) { // BRANCH
    uint32_t Imm = (((Insn >> 31) & 1u) << 12) | (((Insn >> 7) & 1u) << 11) |
                   (((Insn >> 25) & 0x3Fu) << 5) | (((Insn >> 8) & 0xFu) << 1);
    T.IsTerm = true; T.HasTarget = true; T.HasFallthrough = true;
    T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Imm, 13));
    return T;
  }
  return T;
}

} // namespace

bool EmitRiscVRegionToIR(IREmitter& Emitter,
                         const uint8_t* Code,
                         size_t CodeSize,
                         uint64_t BasePC,
                         uint64_t EntryPC,
                         uint32_t MaxInstructions,
                         bool Is64Bit,
                         uint32_t& OutDecodedInsns) {
  OutDecodedInsns = 0;
  const OpSize XLen = Is64Bit ? OpSize::i64Bit : OpSize::i32Bit;

  std::set<uint64_t> BlockStarts;
  std::queue<uint64_t> Work;
  auto AddStart = [&](uint64_t PC) {
    if (PC >= BasePC && PC + 2 <= BasePC + CodeSize) {
      if (BlockStarts.insert(PC).second) Work.push(PC);
    }
  };
  AddStart(EntryPC);

  uint32_t Budget = MaxInstructions;
  while (!Work.empty() && BlockStarts.size() < 64 && Budget > 0) {
    uint64_t PC = Work.front();
    Work.pop();
    while (Budget > 0) {
      RVTerm Term = ClassifyRV(Code, CodeSize, BasePC, PC);
      --Budget;
      if (Term.IsTerm) {
        if (Term.HasTarget) AddStart(Term.TargetPC);
        if (Term.HasFallthrough) AddStart(PC + Term.Len);
        break;
      }
      PC += Term.Len;
      if (BlockStarts.count(PC)) break;
    }
  }
  if (BlockStarts.empty()) return false;

  std::vector<uint64_t> SortedStarts(BlockStarts.begin(), BlockStarts.end());
  auto EntryIt = std::find(SortedStarts.begin(), SortedStarts.end(), EntryPC);
  if (EntryIt != SortedStarts.end() && EntryIt != SortedStarts.begin()) {
    std::iter_swap(SortedStarts.begin(), EntryIt);
  }

  auto IRHeader = Emitter._IRHeader(Emitter.Invalid(), EntryPC, 0, MaxInstructions, 0, 0);
  std::map<uint64_t, Ref> BlockMap;
  Ref LastBlock = nullptr;
  for (uint64_t BPC : SortedStarts) {
    auto Block = Emitter.CreateCodeNode(true, static_cast<uint32_t>(BPC - EntryPC));
    BlockMap[BPC] = Block.Node;
    if (LastBlock) Emitter.LinkCodeBlocks(LastBlock, Block.Node);
    LastBlock = Block.Node;
  }
  IRHeader.first->Blocks = Emitter.WrapNode(BlockMap[EntryPC]);

  std::vector<std::pair<uint64_t, Ref>> DeferredExitBlocks;
  auto GetOrCreateExitBlock = [&](uint64_t TargetPC) -> Ref {
    auto It = BlockMap.find(TargetPC);
    if (It != BlockMap.end()) return It->second;
    auto ExitBlk = Emitter.CreateCodeNode(false, 0);
    Emitter.LinkCodeBlocks(LastBlock, ExitBlk.Node);
    LastBlock = ExitBlk.Node;
    BlockMap[TargetPC] = ExitBlk.Node;
    DeferredExitBlocks.push_back({TargetPC, ExitBlk.Node});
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

  for (uint64_t StartPC : SortedStarts) {
    Emitter.SetCurrentCodeBlock(BlockMap[StartPC]);
    IRBlockBuilder B(Emitter, XLen);
    B.ResetBlockCache();

    uint64_t PC = StartPC;
    bool Terminated = false;

    while (!Terminated) {
      bool Ok = false;
      uint16_t Low = ReadU16(Code, CodeSize, BasePC, PC, Ok);
      if (!Ok) { B.EmitExit(PC); Terminated = true; break; }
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
        } else if (Q == 1u && (Funct3 == 5u || (Funct3 == 1u && !Is64Bit))) { // C.J / C.JAL
          uint32_t Imm =
              (((Low >> 12) & 1u) << 11) | (((Low >> 11) & 1u) << 4) | (((Low >> 9) & 3u) << 8) |
              (((Low >> 8) & 1u) << 10) | (((Low >> 7) & 1u) << 6) | (((Low >> 6) & 1u) << 7) |
              (((Low >> 3) & 7u) << 1) | (((Low >> 2) & 1u) << 5);
          uint64_t Target = PC + static_cast<uint64_t>(SignExtend(Imm, 12));
          if (Funct3 == 1u) WriteRV(B, 1u, B.Const(XLen, PC + 2), XLen);
          B.FlushAll();
          auto It = BlockMap.find(Target);
          if (It != BlockMap.end()) Emitter._Jump(It->second);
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
        } else if (Q == 2u && Funct3 == 4u) { // C.MV / C.ADD / C.JR / C.JALR
          uint32_t Rs2 = (Low >> 2) & 0x1Fu;
          uint32_t Rd = (Low >> 7) & 0x1Fu;
          bool Bit12 = (Low >> 12) & 1u;
          if (Rs2 == 0u && Rd != 0u) {
            Ref Target = ReadRV(B, Rd, XLen);
            if (Bit12) WriteRV(B, 1u, B.Const(XLen, PC + 2), XLen);
            B.EmitDynamicExit(Target);
            Terminated = true; break;
          } else if (Rs2 != 0u && Rd != 0u) {
            Ref S2 = ReadRV(B, Rs2, XLen);
            WriteRV(B, Rd, Bit12 ? Emitter._Add(XLen, ReadRV(B, Rd, XLen), S2).Node : S2, XLen);
          }
        }
        PC += 2;
      } else {
        uint32_t Insn = ReadU32(Code, CodeSize, BasePC, PC, Ok);
        if (!Ok) { B.EmitExit(PC); Terminated = true; break; }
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
          B.FlushAll();
          auto It = BlockMap.find(Target);
          if (It != BlockMap.end()) Emitter._Jump(It->second);
          else B.EmitExit(Target);
          Terminated = true;
          break;
        }
        case 0x67u: { // JALR
          int64_t Imm = SignExtend(Insn >> 20, 12);
          Ref Base = ReadRV(B, Rs1, XLen);
          Ref Target = Emitter._And(XLen, Emitter._Add(XLen, Base, B.Const(XLen, static_cast<uint64_t>(Imm))).Node,
                                    B.Const(XLen, ~1ULL)).Node;
          WriteRV(B, Rd, B.Const(XLen, PC + 4), XLen);
          B.EmitDynamicExit(Target);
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
          Ref Addr = Imm == 0 ? Base : Emitter._Add(XLen, Base, B.Const(XLen, static_cast<uint64_t>(Imm))).Node;
          OpSize MemSz = (Funct3 == 0u || Funct3 == 4u) ? OpSize::i8Bit
                       : (Funct3 == 1u || Funct3 == 5u) ? OpSize::i16Bit
                       : (Funct3 == 2u || Funct3 == 6u) ? OpSize::i32Bit
                                                        : OpSize::i64Bit;
          Ref Val = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
          if (Funct3 == 0u) Val = Emitter._Sbfe(XLen, 8, 0, Val).Node;
          else if (Funct3 == 1u) Val = Emitter._Sbfe(XLen, 16, 0, Val).Node;
          else if (Funct3 == 2u && Is64Bit) Val = Emitter._Sbfe(XLen, 32, 0, Val).Node;
          WriteRV(B, Rd, Val, XLen);
          break;
        }
        case 0x23u: { // STORE
          int64_t Imm = SignExtend(((Insn >> 25) << 5) | Rd, 12);
          Ref Base = ReadRV(B, Rs1, XLen);
          Ref Addr = Imm == 0 ? Base : Emitter._Add(XLen, Base, B.Const(XLen, static_cast<uint64_t>(Imm))).Node;
          OpSize MemSz = (Funct3 == 0u) ? OpSize::i8Bit
                       : (Funct3 == 1u) ? OpSize::i16Bit
                       : (Funct3 == 2u) ? OpSize::i32Bit
                                        : OpSize::i64Bit;
          Emitter._StoreMem(RegClass::GPR, MemSz, ReadRV(B, Rs2, MemSz), Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1);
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
          case 0: Res = Emitter._Add(OpSz, S1, B.Const(OpSz, static_cast<uint64_t>(Imm))).Node; break; // ADDI/ADDIW
          case 2: Res = Emitter._Select(OpSz, OpSz, CondClass::SLT, S1, B.Const(OpSz, static_cast<uint64_t>(Imm)), B.Const(OpSz, 1), B.Zero(OpSz)).Node; break; // SLTI
          case 3: Res = Emitter._Select(OpSz, OpSz, CondClass::ULT, S1, B.Const(OpSz, static_cast<uint64_t>(Imm)), B.Const(OpSz, 1), B.Zero(OpSz)).Node; break; // SLTIU
          case 4: Res = Emitter._Xor(OpSz, S1, B.Const(OpSz, static_cast<uint64_t>(Imm))).Node; break; // XORI
          case 6: Res = Emitter._Or(OpSz, S1, B.Const(OpSz, static_cast<uint64_t>(Imm))).Node; break;  // ORI
          case 7: Res = Emitter._And(OpSz, S1, B.Const(OpSz, static_cast<uint64_t>(Imm))).Node; break; // ANDI
          case 1: Res = Emitter._Lshl(OpSz, S1, B.Const(OpSz, (Insn >> 20) & (IsW || !Is64Bit ? 0x1Fu : 0x3Fu))).Node; break; // SLLI
          case 5: {
            uint32_t ShAmt = (Insn >> 20) & (IsW || !Is64Bit ? 0x1Fu : 0x3Fu);
            bool Arith = (Insn >> 30) & 1u;
            Res = Arith ? Emitter._Ashr(OpSz, S1, B.Const(OpSz, ShAmt)).Node
                        : Emitter._Lshr(OpSz, S1, B.Const(OpSz, ShAmt)).Node;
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
              Ref SignHi = Emitter._Ashr(OpSz, S1, B.Const(OpSz, OpSz == OpSize::i64Bit ? 63 : 31)).Node;
              Res = Emitter._Div(OpSz, S1, SignHi, S2, Emitter.Invalid(), Emitter.Invalid()).Node;
              break;
            }
            case 5: // DIVU
              Res = Emitter._UDiv(OpSz, S1, B.Zero(OpSz), S2, Emitter.Invalid(), Emitter.Invalid()).Node;
              break;
            case 6: { // REM
              Ref SignHi = Emitter._Ashr(OpSz, S1, B.Const(OpSz, OpSz == OpSize::i64Bit ? 63 : 31)).Node;
              Ref RemOut = Emitter._AllocateGPR(false).Node;
              Emitter._Div(OpSz, S1, SignHi, S2, Emitter.Invalid(), RemOut);
              Res = RemOut;
              break;
            }
            case 7: { // REMU
              Ref RemOut = Emitter._AllocateGPR(false).Node;
              Emitter._UDiv(OpSz, S1, B.Zero(OpSz), S2, Emitter.Invalid(), RemOut);
              Res = RemOut;
              break;
            }
            default: break;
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
        case 0x2Fu: { // AMO (Atomics)
          OpSize MemSz = (Funct3 == 3u) ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Funct5 = (Insn >> 27) & 0x1Fu;
          Ref Addr = ReadRV(B, Rs1, XLen);
          Ref Val = ReadRV(B, Rs2, MemSz);
          Ref Old = nullptr;
          if (Funct5 == 0x00u) Old = Emitter._AtomicFetchAdd(MemSz, Val, Addr).Node;
          else if (Funct5 == 0x01u) Old = Emitter._AtomicSwap(MemSz, Val, Addr).Node;
          else if (Funct5 == 0x04u) Old = Emitter._AtomicFetchXor(MemSz, Val, Addr).Node;
          else if (Funct5 == 0x08u) Old = Emitter._AtomicFetchOr(MemSz, Val, Addr).Node;
          else if (Funct5 == 0x0Cu) Old = Emitter._AtomicFetchAnd(MemSz, Val, Addr).Node;
          if (Old) WriteRV(B, Rd, Old, MemSz);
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

      if (BlockStarts.count(PC)) {
        B.FlushAll();
        Emitter._Jump(BlockMap[PC]);
        Terminated = true;
      }
    }
  }

  for (const auto& [TargetPC, ExitBlk] : DeferredExitBlocks) {
    Emitter.SetCurrentCodeBlock(ExitBlk);
    IRBlockBuilder B(Emitter, XLen);
    B.EmitExit(TargetPC);
  }

  return true;
}

} // namespace FEXCore::Frontend
