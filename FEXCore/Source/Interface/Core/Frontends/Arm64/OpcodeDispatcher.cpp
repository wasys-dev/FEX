// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/Arm64/OpcodeDispatcher.h"
#include "Interface/Core/Frontends/Arm64/Decoder.h"
#include "Interface/Core/Frontends/Arm64/Frontend.h"
#include "Interface/Core/Frontends/IRBlockBuilder.h"

#include "Interface/IR/IREmitter.h"

#include <FEXCore/IR/IR.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <vector>

namespace FEXCore::Frontend {

using namespace FEXCore::IR;
using namespace FEXCore::Frontend::Arm64;

bool EmitAArch64RegionToIR(IREmitter& Emitter,
                           const uint8_t* Code,
                           size_t CodeSize,
                           uint64_t BasePC,
                           uint64_t EntryPC,
                           uint32_t MaxInstructions,
                           uint32_t& OutDecodedInsns) {
  OutDecodedInsns = 0;
  std::vector<uint64_t> SortedStarts = DiscoverA64Blocks(Code, CodeSize, BasePC, EntryPC, MaxInstructions);
  if (SortedStarts.empty()) return false;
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

  // Phase 3: Emit FEXCore::IR for each discovered block
  for (size_t Bi = 0; Bi < SortedStarts.size(); ++Bi) {
    uint64_t StartPC = SortedStarts[Bi];
    Ref BlockNode = BlockMap[StartPC];
    Emitter.SetCurrentCodeBlock(BlockNode);
    IRBlockBuilder B(Emitter, OpSize::i64Bit);
    B.ResetBlockCache();

    uint64_t PC = StartPC;
    bool Terminated = false;

    while (!Terminated) {
      bool Ok = false;
      uint32_t Insn = ReadU32(Code, CodeSize, BasePC, PC, Ok);
      if (!Ok) {
        B.EmitExit(PC);
        Terminated = true;
        break;
      }

      Emitter._GuestOpcode(static_cast<uint32_t>(PC - EntryPC));
      ++OutDecodedInsns;

      const uint32_t Op0 = (Insn >> 25) & 0xFu;

      // ---------------------------------------------------------------
      // 1. Branches & System
      // ---------------------------------------------------------------
      if ((Insn & 0xFC000000u) == 0x14000000u) { // B
        uint64_t Target = PC + static_cast<uint64_t>(SignExtend(Insn & 0x03FFFFFFu, 26) * 4);
        B.FlushAll();
        auto It = BlockMap.find(Target);
        if (It != BlockMap.end()) {
          Emitter._Jump(It->second);
        } else {
          B.EmitExit(Target);
        }
        Terminated = true;
        break;
      }
      if ((Insn & 0xFC000000u) == 0x94000000u) { // BL
        uint64_t Target = PC + static_cast<uint64_t>(SignExtend(Insn & 0x03FFFFFFu, 26) * 4);
        B.WriteGPR(30, B.Const64(PC + 4), OpSize::i64Bit);
        B.FlushAll();
        auto It = BlockMap.find(Target);
        if (It != BlockMap.end()) {
          Emitter._Jump(It->second);
        } else {
          B.EmitExit(Target);
        }
        Terminated = true;
        break;
      }
      if ((Insn & 0xFF000010u) == 0x54000000u) { // B.cond
        uint32_t Cond = Insn & 0xFu;
        uint64_t Target = PC + static_cast<uint64_t>(SignExtend((Insn >> 5) & 0x7FFFFu, 19) * 4);
        B.FlushAll();
        Ref TBlk = GetOrCreateExitBlock(Target);
        Ref FBlk = GetOrCreateExitBlock(PC + 4);
        Emitter._CondJump(Emitter.Invalid(), Emitter.Invalid(), TBlk, FBlk, MapA64Cond(Cond), OpSize::i64Bit, true);
        Terminated = true;
        break;
      }
      if ((Insn & 0x7E000000u) == 0x34000000u) { // CBZ / CBNZ
        bool Sf = (Insn >> 31) & 1u;
        bool IsNz = (Insn >> 24) & 1u;
        uint32_t Rt = Insn & 31u;
        uint64_t Target = PC + static_cast<uint64_t>(SignExtend((Insn >> 5) & 0x7FFFFu, 19) * 4);
        OpSize Sz = Sf ? OpSize::i64Bit : OpSize::i32Bit;
        Ref Val = B.ReadGPR(Rt, Sz, true);
        Ref Zero = B.Zero(Sz);
        B.FlushAll();
        Ref TBlk = GetOrCreateExitBlock(Target);
        Ref FBlk = GetOrCreateExitBlock(PC + 4);
        Emitter._CondJump(Val, Zero, TBlk, FBlk, IsNz ? CondClass::NEQ : CondClass::EQ, Sz, false);
        Terminated = true;
        break;
      }
      if ((Insn & 0x7E000000u) == 0x36000000u) { // TBZ / TBNZ
        bool B5 = (Insn >> 31) & 1u;
        bool IsNz = (Insn >> 24) & 1u;
        uint32_t B40 = (Insn >> 19) & 0x1Fu;
        uint32_t Bit = (B5 ? 32u : 0u) | B40;
        uint32_t Rt = Insn & 31u;
        uint64_t Target = PC + static_cast<uint64_t>(SignExtend((Insn >> 5) & 0x3FFFu, 14) * 4);
        OpSize Sz = Bit >= 32u ? OpSize::i64Bit : OpSize::i32Bit;
        Ref Val = B.ReadGPR(Rt, Sz, true);
        auto BitNode = Emitter._InlineConstant(Bit);
        B.FlushAll();
        Ref TBlk = GetOrCreateExitBlock(Target);
        Ref FBlk = GetOrCreateExitBlock(PC + 4);
        Emitter._CondJump(Val, BitNode.Node, TBlk, FBlk, IsNz ? CondClass::TSTNZ : CondClass::TSTZ, Sz, false);
        Terminated = true;
        break;
      }
      if ((Insn & 0xFFFFFC1Fu) == 0xD65F0000u || (Insn & 0xFFFFFC1Fu) == 0xD61F0000u) { // RET / BR
        uint32_t Rn = (Insn >> 5) & 31u;
        Ref Target = B.ReadGPR(Rn, OpSize::i64Bit, true);
        B.EmitDynamicExit(Target);
        Terminated = true;
        break;
      }
      if ((Insn & 0xFFFFFC1Fu) == 0xD63F0000u) { // BLR
        uint32_t Rn = (Insn >> 5) & 31u;
        Ref Target = B.ReadGPR(Rn, OpSize::i64Bit, true);
        B.WriteGPR(30, B.Const64(PC + 4), OpSize::i64Bit);
        B.EmitDynamicExit(Target);
        Terminated = true;
        break;
      }
      if ((Insn & 0xFFE0001Fu) == 0xD4000001u) { // SVC #imm
        Ref Nr = B.ReadGPR(8, OpSize::i64Bit, false);
        Emitter._StoreContextGPR(OpSize::i64Bit, Nr, CPUStateOffsets::SyscallNr);
        for (uint32_t A = 0; A < 6; ++A) {
          Ref Arg = B.ReadGPR(A, OpSize::i64Bit, false);
          Emitter._StoreContextGPR(OpSize::i64Bit, Arg, CPUStateOffsets::SyscallArgOffset(A));
        }
        Emitter._StoreContextGPR(OpSize::i64Bit, B.Const64(PC + 4), CPUStateOffsets::RIP);
        B.FlushAll();
        Emitter._Syscall();
        Terminated = true;
        break;
      }
      if (Insn == 0xD503201Fu || (Insn & 0xFFFFF0FFu) == 0xD503309Fu || // NOP / DSB / DMB / ISB
          (Insn & 0xFFFFF0FFu) == 0xD50330BFu || (Insn & 0xFFFFF0FFu) == 0xD50330DFu) {
        if (Insn != 0xD503201Fu) {
          Emitter._Fence(FenceType::LoadStore);
        }
      } else if ((Insn & 0xFFF00000u) == 0xD5300000u) { // MRS
        uint32_t SysReg = (Insn >> 5) & 0x7FFFu;
        uint32_t Rt = Insn & 31u;
        if (SysReg == 0x5E82u) { // TPIDR_EL0
          Ref Tp = Emitter._LoadContextGPR(OpSize::i64Bit, CPUStateOffsets::TPIDR).Node;
          B.WriteGPR(Rt, Tp, OpSize::i64Bit, true);
        } else {
          B.WriteGPR(Rt, B.Zero(OpSize::i64Bit), OpSize::i64Bit, true);
        }
      } else if ((Insn & 0xFFF00000u) == 0xD5100000u) { // MSR
        uint32_t SysReg = (Insn >> 5) & 0x7FFFu;
        uint32_t Rt = Insn & 31u;
        if (SysReg == 0x5E82u) {
          Ref Val = B.ReadGPR(Rt, OpSize::i64Bit, true);
          Emitter._StoreContextGPR(OpSize::i64Bit, Val, CPUStateOffsets::TPIDR);
        }
      }

      // ---------------------------------------------------------------
      // 2. Data Processing (Immediate)
      // ---------------------------------------------------------------
      else if ((Op0 & 0xEu) == 0x8u) {
        uint32_t Op1 = (Insn >> 23) & 0x7u;
        if ((Op1 & 0x6u) == 0x0u) { // PC-rel: ADR / ADRP
          bool IsAdrp = (Insn >> 31) & 1u;
          uint32_t Rd = Insn & 31u;
          int64_t Imm = SignExtend((((Insn >> 5) & 0x7FFFFu) << 2) | ((Insn >> 29) & 3u), 21);
          uint64_t Val = IsAdrp ? ((PC & ~0xFFFULL) + static_cast<uint64_t>(Imm << 12))
                                : (PC + static_cast<uint64_t>(Imm));
          B.WriteGPR(Rd, B.Const64(Val), OpSize::i64Bit, true);
        } else if (Op1 == 0x2u || Op1 == 0x3u) { // ADD/ADDS/SUB/SUBS (imm)
          bool Sf = (Insn >> 31) & 1u;
          bool Sub = (Insn >> 30) & 1u;
          bool SetFlags = (Insn >> 29) & 1u;
          bool Sh = (Insn >> 22) & 1u;
          uint64_t Imm = ((Insn >> 10) & 0xFFFu) << (Sh ? 12u : 0u);
          uint32_t Rn = (Insn >> 5) & 31u;
          uint32_t Rd = Insn & 31u;
          OpSize Sz = Sf ? OpSize::i64Bit : OpSize::i32Bit;
          Ref Src1 = B.ReadGPR(Rn, Sz, false); // SP allowed
          Ref Src2 = B.Const(Sz, Imm);
          if (SetFlags && Rd == 31u) {
            if (Sub) Emitter._SubNZCV(Sz, Src1, Src2);
            else Emitter._AddNZCV(Sz, Src1, Src2);
          } else if (SetFlags) {
            Ref Res = Sub ? Emitter._SubWithFlags(Sz, Src1, Src2).Node
                          : Emitter._AddWithFlags(Sz, Src1, Src2).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          } else {
            Ref Res = Sub ? Emitter._Sub(Sz, Src1, Src2).Node
                          : Emitter._Add(Sz, Src1, Src2).Node;
            B.WriteGPR(Rd, Res, Sz, false);
          }
        } else if (Op1 == 0x4u) { // Logical (imm): AND/ORR/EOR/ANDS
          bool Sf = (Insn >> 31) & 1u;
          uint32_t Opc = (Insn >> 29) & 3u;
          uint32_t N = (Insn >> 22) & 1u;
          uint32_t Immr = (Insn >> 16) & 0x3Fu;
          uint32_t Imms = (Insn >> 10) & 0x3Fu;
          uint32_t Rn = (Insn >> 5) & 31u;
          uint32_t Rd = Insn & 31u;
          OpSize Sz = Sf ? OpSize::i64Bit : OpSize::i32Bit;
          uint64_t Imm = DecodeBitMasks(N, Imms, Immr, Sf ? 64u : 32u);
          Ref Src1 = B.ReadGPR(Rn, Sz, true);
          Ref Src2 = B.Const(Sz, Imm);
          if (Opc == 3u) { // ANDS / TST
            if (Rd == 31u) {
              Emitter._TestNZ(Sz, Src1, Src2);
            } else {
              Ref Res = Emitter._AndWithFlags(Sz, Src1, Src2).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            }
          } else {
            Ref Res = (Opc == 0u) ? Emitter._And(Sz, Src1, Src2).Node
                    : (Opc == 1u) ? Emitter._Or(Sz, Src1, Src2).Node
                                  : Emitter._Xor(Sz, Src1, Src2).Node;
            B.WriteGPR(Rd, Res, Sz, false);
          }
        } else if (Op1 == 0x5u) { // Move wide (imm): MOVN/MOVZ/MOVK
          bool Sf = (Insn >> 31) & 1u;
          uint32_t Opc = (Insn >> 29) & 3u;
          uint32_t Hw = (Insn >> 21) & 3u;
          uint64_t Imm16 = (Insn >> 5) & 0xFFFFu;
          uint32_t Rd = Insn & 31u;
          OpSize Sz = Sf ? OpSize::i64Bit : OpSize::i32Bit;
          uint64_t Shifted = Imm16 << (Hw * 16u);
          if (Opc == 2u) { // MOVZ
            B.WriteGPR(Rd, B.Const(Sz, Shifted), Sz, true);
          } else if (Opc == 0u) { // MOVN
            uint64_t Val = Sf ? ~Shifted : (static_cast<uint32_t>(~Shifted));
            B.WriteGPR(Rd, B.Const(Sz, Val), Sz, true);
          } else if (Opc == 3u) { // MOVK
            uint64_t Mask = ~(0xFFFFULL << (Hw * 16u));
            Ref Old = B.ReadGPR(Rd, Sz, true);
            Ref Cleared = Emitter._And(Sz, Old, B.Const(Sz, Mask)).Node;
            Ref Res = Emitter._Or(Sz, Cleared, B.Const(Sz, Shifted)).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          }
        } else if (Op1 == 0x6u) { // Bitfield: SBFM/BFM/UBFM
          bool Sf = (Insn >> 31) & 1u;
          uint32_t Opc = (Insn >> 29) & 3u;
          uint32_t Immr = (Insn >> 16) & 0x3Fu;
          uint32_t Imms = (Insn >> 10) & 0x3Fu;
          uint32_t Rn = (Insn >> 5) & 31u;
          uint32_t Rd = Insn & 31u;
          uint32_t WidthBits = Sf ? 64u : 32u;
          OpSize Sz = Sf ? OpSize::i64Bit : OpSize::i32Bit;
          Ref Src = B.ReadGPR(Rn, Sz, true);
          if (Opc == 0u || Opc == 2u) { // SBFM / UBFM
            if (Imms >= Immr) {
              uint8_t Width = static_cast<uint8_t>(Imms - Immr + 1u);
              uint8_t Lsb = static_cast<uint8_t>(Immr);
              Ref Res = (Opc == 0u) ? Emitter._Sbfe(Sz, Width, Lsb, Src).Node
                                    : Emitter._Bfe(Sz, Width, Lsb, Src).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            } else {
              // LSL / SXTB / SXTH / UXTB / UXTH alias (Imms < Immr)
              uint32_t Shift = WidthBits - Immr;
              uint64_t KeepMask = ((Imms + 1u) >= 64u) ? ~0ULL : ((1ULL << (Imms + 1u)) - 1ULL);
              Ref Masked = Emitter._And(Sz, Src, B.Const(Sz, KeepMask)).Node;
              if (Opc == 0u) { // sign extend low Imms+1 bits then shift left
                uint32_t TopShift = WidthBits - (Imms + 1u);
                Ref Shl = Emitter._Lshl(Sz, Src, B.Const(Sz, TopShift)).Node;
                Masked = Emitter._Ashr(Sz, Shl, B.Const(Sz, TopShift)).Node;
              }
              Ref Res = Emitter._Lshl(Sz, Masked, B.Const(Sz, Shift)).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            }
          } else if (Opc == 1u) { // BFM
            Ref Dst = B.ReadGPR(Rd, Sz, true);
            if (Imms >= Immr) {
              uint8_t Width = static_cast<uint8_t>(Imms - Immr + 1u);
              Ref Ext = Emitter._Bfe(Sz, Width, static_cast<uint8_t>(Immr), Src).Node;
              Ref Res = Emitter._Bfi(Sz, Width, 0, Dst, Ext).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            } else {
              uint8_t Width = static_cast<uint8_t>(Imms + 1u);
              uint8_t Lsb = static_cast<uint8_t>(WidthBits - Immr);
              Ref Res = Emitter._Bfi(Sz, Width, Lsb, Dst, Src).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            }
          }
        } else if (Op1 == 0x7u) { // EXTR
          bool Sf = (Insn >> 31) & 1u;
          uint32_t Rm = (Insn >> 16) & 31u;
          uint32_t Imms = (Insn >> 10) & 0x3Fu;
          uint32_t Rn = (Insn >> 5) & 31u;
          uint32_t Rd = Insn & 31u;
          OpSize Sz = Sf ? OpSize::i64Bit : OpSize::i32Bit;
          Ref Hi = B.ReadGPR(Rn, Sz, true);
          Ref Lo = B.ReadGPR(Rm, Sz, true);
          Ref Res = Emitter._Extr(Sz, Hi, Lo, static_cast<uint8_t>(Imms)).Node;
          B.WriteGPR(Rd, Res, Sz, true);
        }
      }

      // ---------------------------------------------------------------
      // 3. Data Processing (Register)
      // ---------------------------------------------------------------
      else if ((Op0 & 0x7u) == 0x5u) {
        bool Sf = (Insn >> 31) & 1u;
        OpSize Sz = Sf ? OpSize::i64Bit : OpSize::i32Bit;
        uint32_t Op1 = (Insn >> 28) & 1u;
        uint32_t Op2 = (Insn >> 21) & 0xFu;
        uint32_t Rm = (Insn >> 16) & 31u;
        uint32_t Rn = (Insn >> 5) & 31u;
        uint32_t Rd = Insn & 31u;

        if (Op1 == 0u && (Op2 & 0x8u) == 0u) { // Logical (shifted register)
          uint32_t Opc = (Insn >> 29) & 3u;
          uint32_t Shift = (Insn >> 22) & 3u;
          bool N = (Insn >> 21) & 1u;
          uint32_t Imm6 = (Insn >> 10) & 0x3Fu;
          Ref S1 = B.ReadGPR(Rn, Sz, true);
          Ref S2 = B.ReadGPR(Rm, Sz, true);
          if (Imm6 != 0) {
            Ref ShAmt = B.Const(Sz, Imm6);
            S2 = (Shift == 0u) ? Emitter._Lshl(Sz, S2, ShAmt).Node
               : (Shift == 1u) ? Emitter._Lshr(Sz, S2, ShAmt).Node
               : (Shift == 2u) ? Emitter._Ashr(Sz, S2, ShAmt).Node
                               : Emitter._Ror(Sz, S2, ShAmt).Node;
          }
          if (N) S2 = Emitter._Not(Sz, S2).Node;
          if (Opc == 3u) { // ANDS / BICS
            if (Rd == 31u) Emitter._TestNZ(Sz, S1, S2);
            else B.WriteGPR(Rd, Emitter._AndWithFlags(Sz, S1, S2).Node, Sz, true);
          } else {
            Ref Res = (Opc == 0u) ? Emitter._And(Sz, S1, S2).Node
                    : (Opc == 1u) ? Emitter._Or(Sz, S1, S2).Node
                                  : Emitter._Xor(Sz, S1, S2).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          }
        } else if (Op1 == 0u && (Op2 & 0x9u) == 0x8u) { // Add/Sub (shifted register)
          bool Sub = (Insn >> 30) & 1u;
          bool SetFlags = (Insn >> 29) & 1u;
          uint32_t Shift = (Insn >> 22) & 3u;
          uint32_t Imm6 = (Insn >> 10) & 0x3Fu;
          Ref S1 = B.ReadGPR(Rn, Sz, true);
          Ref S2 = B.ReadGPR(Rm, Sz, true);
          if (Imm6 != 0) {
            Ref ShAmt = B.Const(Sz, Imm6);
            S2 = (Shift == 0u) ? Emitter._Lshl(Sz, S2, ShAmt).Node
               : (Shift == 1u) ? Emitter._Lshr(Sz, S2, ShAmt).Node
                               : Emitter._Ashr(Sz, S2, ShAmt).Node;
          }
          if (SetFlags && Rd == 31u) {
            if (Sub) Emitter._SubNZCV(Sz, S1, S2);
            else Emitter._AddNZCV(Sz, S1, S2);
          } else if (SetFlags) {
            Ref Res = Sub ? Emitter._SubWithFlags(Sz, S1, S2).Node
                          : Emitter._AddWithFlags(Sz, S1, S2).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          } else {
            Ref Res = Sub ? Emitter._Sub(Sz, S1, S2).Node
                          : Emitter._Add(Sz, S1, S2).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          }
        } else if (Op1 == 0u && (Op2 & 0x9u) == 0x9u) { // Add/Sub (extended register)
          bool Sub = (Insn >> 30) & 1u;
          bool SetFlags = (Insn >> 29) & 1u;
          uint32_t Option = (Insn >> 13) & 7u;
          uint32_t Imm3 = (Insn >> 10) & 7u;
          Ref S1 = B.ReadGPR(Rn, Sz, false);
          Ref S2 = B.ReadGPR(Rm, Sz, true);
          switch (Option) {
          case 0: S2 = Emitter._Bfe(Sz, 8, 0, S2).Node; break;
          case 1: S2 = Emitter._Bfe(Sz, 16, 0, S2).Node; break;
          case 2: S2 = Emitter._Bfe(Sz, 32, 0, S2).Node; break;
          case 4: S2 = Emitter._Sbfe(Sz, 8, 0, S2).Node; break;
          case 5: S2 = Emitter._Sbfe(Sz, 16, 0, S2).Node; break;
          case 6: S2 = Emitter._Sbfe(Sz, 32, 0, S2).Node; break;
          default: break;
          }
          if (Imm3 != 0) S2 = Emitter._Lshl(Sz, S2, B.Const(Sz, Imm3)).Node;
          if (SetFlags && Rd == 31u) {
            if (Sub) Emitter._SubNZCV(Sz, S1, S2);
            else Emitter._AddNZCV(Sz, S1, S2);
          } else if (SetFlags) {
            Ref Res = Sub ? Emitter._SubWithFlags(Sz, S1, S2).Node
                          : Emitter._AddWithFlags(Sz, S1, S2).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          } else {
            Ref Res = Sub ? Emitter._Sub(Sz, S1, S2).Node
                          : Emitter._Add(Sz, S1, S2).Node;
            B.WriteGPR(Rd, Res, Sz, false);
          }
        } else if (Op1 == 1u && Op2 == 0x6u) { // Data-processing (2 source) / (1 source)
          uint32_t Opc = (Insn >> 10) & 0x3Fu;
          bool S = (Insn >> 29) & 1u;
          if (!S && ((Insn >> 30) & 1u) == 1u) { // 1-source: RBIT/REV/CLZ
            Ref S1 = B.ReadGPR(Rn, Sz, true);
            Ref Res = nullptr;
            if (Opc == 0u) Res = Emitter._Rbit(Sz, S1).Node;
            else if (Opc == 2u && !Sf) Res = Emitter._Rev(OpSize::i32Bit, S1).Node;
            else if (Opc == 3u && Sf) Res = Emitter._Rev(OpSize::i64Bit, S1).Node;
            else if (Opc == 4u) {
              Ref Msb = Emitter._FindMSB(Sz, S1).Node;
              Res = Emitter._Sub(Sz, B.Const(Sz, Sf ? 63 : 31), Msb).Node;
            }
            if (Res) B.WriteGPR(Rd, Res, Sz, true);
          } else { // 2-source: UDIV/SDIV/LSLV/LSRV/ASRV/RORV
            Ref S1 = B.ReadGPR(Rn, Sz, true);
            Ref S2 = B.ReadGPR(Rm, Sz, true);
            Ref Res = nullptr;
            switch (Opc) {
            case 2u: // UDIV
              Res = Emitter._UDiv(Sz, S1, B.Zero(Sz), S2, Emitter.Invalid(), Emitter.Invalid()).Node;
              break;
            case 3u: { // SDIV
              Ref SignHi = Emitter._Ashr(Sz, S1, B.Const(Sz, Sf ? 63 : 31)).Node;
              Res = Emitter._Div(Sz, S1, SignHi, S2, Emitter.Invalid(), Emitter.Invalid()).Node;
              break;
            }
            case 8u: Res = Emitter._Lshl(Sz, S1, S2).Node; break;
            case 9u: Res = Emitter._Lshr(Sz, S1, S2).Node; break;
            case 10u: Res = Emitter._Ashr(Sz, S1, S2).Node; break;
            case 11u: Res = Emitter._Ror(Sz, S1, S2).Node; break;
            default: break;
            }
            if (Res) B.WriteGPR(Rd, Res, Sz, true);
          }
        } else if (Op1 == 1u && Op2 == 0x4u) { // Conditional select: CSEL/CSINC/CSINV/CSNEG
          uint32_t Cond = (Insn >> 12) & 0xFu;
          bool Opc = (Insn >> 30) & 1u;
          uint32_t Op2Low = (Insn >> 10) & 3u;
          Ref TVal = B.ReadGPR(Rn, Sz, true);
          Ref FVal = B.ReadGPR(Rm, Sz, true);
          if (!Opc && Op2Low == 0u) { // CSEL
            B.WriteGPR(Rd, Emitter._NZCVSelect(Sz, MapA64Cond(Cond), TVal, FVal).Node, Sz, true);
          } else if (!Opc && Op2Low == 1u) { // CSINC
            B.WriteGPR(Rd, Emitter._NZCVSelectIncrement(Sz, MapA64Cond(Cond), TVal, FVal).Node, Sz, true);
          } else {
            Ref AltF = Opc ? Emitter._Neg(Sz, FVal).Node : Emitter._Not(Sz, FVal).Node;
            if (Opc && Op2Low == 0u) AltF = Emitter._Not(Sz, FVal).Node;
            B.WriteGPR(Rd, Emitter._NZCVSelect(Sz, MapA64Cond(Cond), TVal, AltF).Node, Sz, true);
          }
        } else if (Op1 == 1u && Op2 == 0x2u) { // CCMP / CCMN
          bool IsCcmn = (Insn >> 30) & 1u;
          bool IsImm = (Insn >> 11) & 1u;
          uint32_t Cond = (Insn >> 12) & 0xFu;
          uint32_t Nzcv = Insn & 0xFu;
          Ref S1 = B.ReadGPR(Rn, Sz, true);
          Ref S2 = IsImm ? B.Const(Sz, Rm) : B.ReadGPR(Rm, Sz, true);
          if (IsCcmn) Emitter._CondAddNZCV(Sz, S1, S2, MapA64Cond(Cond), static_cast<uint8_t>(Nzcv));
          else Emitter._CondSubNZCV(Sz, S1, S2, MapA64Cond(Cond), static_cast<uint8_t>(Nzcv));
        } else if (Op1 == 1u && (Op2 & 0x8u) == 0x8u) { // 3-source: MADD/MSUB/SMADDL/UMADDL/SMULH/UMULH
          uint32_t Op31 = (Insn >> 21) & 7u;
          bool O0 = (Insn >> 15) & 1u;
          uint32_t Ra = (Insn >> 10) & 31u;
          if (Op31 == 0u) { // MADD / MSUB
            Ref Prod = Emitter._Mul(Sz, B.ReadGPR(Rn, Sz, true), B.ReadGPR(Rm, Sz, true)).Node;
            if (Ra == 31u && !O0) {
              B.WriteGPR(Rd, Prod, Sz, true);
            } else {
              Ref Acc = B.ReadGPR(Ra, Sz, true);
              Ref Res = O0 ? Emitter._Sub(Sz, Acc, Prod).Node : Emitter._Add(Sz, Acc, Prod).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            }
          } else if (Op31 == 1u || Op31 == 5u) { // SMADDL / UMADDL
            Ref S1 = B.ReadGPR(Rn, OpSize::i32Bit, true);
            Ref S2 = B.ReadGPR(Rm, OpSize::i32Bit, true);
            Ref W1 = (Op31 == 1u) ? Emitter._Sbfe(OpSize::i64Bit, 32, 0, S1).Node
                                  : Emitter._Bfe(OpSize::i64Bit, 32, 0, S1).Node;
            Ref W2 = (Op31 == 1u) ? Emitter._Sbfe(OpSize::i64Bit, 32, 0, S2).Node
                                  : Emitter._Bfe(OpSize::i64Bit, 32, 0, S2).Node;
            Ref Prod = Emitter._Mul(OpSize::i64Bit, W1, W2).Node;
            if (Ra == 31u && !O0) {
              B.WriteGPR(Rd, Prod, OpSize::i64Bit, true);
            } else {
              Ref Acc = B.ReadGPR(Ra, OpSize::i64Bit, true);
              Ref Res = O0 ? Emitter._Sub(OpSize::i64Bit, Acc, Prod).Node : Emitter._Add(OpSize::i64Bit, Acc, Prod).Node;
              B.WriteGPR(Rd, Res, OpSize::i64Bit, true);
            }
          } else if (Op31 == 2u || Op31 == 6u) { // SMULH / UMULH
            Ref S1 = B.ReadGPR(Rn, OpSize::i64Bit, true);
            Ref S2 = B.ReadGPR(Rm, OpSize::i64Bit, true);
            Ref Res = (Op31 == 2u) ? Emitter._MulH(OpSize::i64Bit, S1, S2).Node
                                   : Emitter._UMulH(OpSize::i64Bit, S1, S2).Node;
            B.WriteGPR(Rd, Res, OpSize::i64Bit, true);
          }
        } else if (Op1 == 1u && Op2 == 0x6u && ((Insn >> 29) & 1u) == 0u) { // 1-source: CLZ / REV / REV32 / RBIT
          uint32_t Opcode = (Insn >> 10) & 0x3Fu;
          Ref S1 = B.ReadGPR(Rn, Sz, true);
          if (Opcode == 4u) { // CLZ
            uint32_t Bits = (Sz == OpSize::i64Bit) ? 64u : 32u;
            Ref Msb = Emitter._FindMSB(Sz, S1).Node;
            Ref Clz = Emitter._Sub(Sz, B.Const(Sz, Bits - 1u), Msb).Node;
            Ref Res = Emitter._Select(Sz, Sz, CondClass::EQ, S1, B.Zero(Sz), B.Const(Sz, Bits), Clz).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          } else if ((Opcode == 3u && Sz == OpSize::i64Bit) || (Opcode == 2u && Sz == OpSize::i32Bit)) { // REV / REV32
            B.WriteGPR(Rd, Emitter._Rev(Sz, S1).Node, Sz, true);
          }
        }
      }

      // ---------------------------------------------------------------
      // 4. Loads & Stores (Scalar + Pair + SIMD Q/D/S + Atomics)
      // ---------------------------------------------------------------
      else if ((Op0 & 0x5u) == 0x4u) {
        uint32_t SizeBits = (Insn >> 30) & 3u;
        bool V = (Insn >> 26) & 1u;
        uint32_t Opc = (Insn >> 22) & 3u;
        uint32_t Rn = (Insn >> 5) & 31u;
        uint32_t Rt = Insn & 31u;

        // Load/Store Pair (STP/LDP)
        if (((Insn >> 27) & 7u) == 5u && !V) {
          bool IsLoad = (Insn >> 22) & 1u;
          uint32_t Type = (Insn >> 23) & 3u; // 1=post, 2=signed offset, 3=pre
          uint32_t Rt2 = (Insn >> 10) & 31u;
          int64_t Imm7 = SignExtend((Insn >> 15) & 0x7Fu, 7);
          OpSize MemSz = (SizeBits == 2u) ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Scale = (SizeBits == 2u) ? 8u : 4u;
          int64_t ByteOff = Imm7 * static_cast<int64_t>(Scale);
          Ref Base = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Addr = Base;
          if (Type == 2u || Type == 3u) {
            Addr = (ByteOff == 0) ? Base : Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(ByteOff))).Node;
          }
          if (IsLoad) {
            Ref V1 = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
            Ref V2 = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, B.Const64(Scale), MemSz, MemOffsetType::SXTX, 1).Node;
            if (SizeBits == 1u) { // LDPSW
              V1 = Emitter._Sbfe(OpSize::i64Bit, 32, 0, V1).Node;
              V2 = Emitter._Sbfe(OpSize::i64Bit, 32, 0, V2).Node;
            }
            B.WriteGPR(Rt, V1, SizeBits == 0u ? OpSize::i32Bit : OpSize::i64Bit, true);
            B.WriteGPR(Rt2, V2, SizeBits == 0u ? OpSize::i32Bit : OpSize::i64Bit, true);
          } else {
            Ref V1 = B.ReadGPR(Rt, MemSz, true);
            Ref V2 = B.ReadGPR(Rt2, MemSz, true);
            Emitter._StoreMem(RegClass::GPR, MemSz, V1, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1);
            Emitter._StoreMem(RegClass::GPR, MemSz, V2, Addr, B.Const64(Scale), MemSz, MemOffsetType::SXTX, 1);
          }
          if (Type == 1u) {
            B.WriteGPR(Rn, Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(ByteOff))).Node, OpSize::i64Bit, false);
          } else if (Type == 3u) {
            B.WriteGPR(Rn, Addr, OpSize::i64Bit, false);
          }
        }
        // LDR (literal)
        else if (((Insn >> 24) & 0x3Fu) == 0x18u && SizeBits < 3u) {
          int64_t Imm19 = SignExtend((Insn >> 5) & 0x7FFFFu, 19) * 4;
          uint64_t Target = PC + static_cast<uint64_t>(Imm19);
          OpSize MemSz = (SizeBits == 1u) ? OpSize::i64Bit : OpSize::i32Bit;
          Ref Val = Emitter._LoadMem(RegClass::GPR, MemSz, B.Const64(Target), Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
          if (SizeBits == 2u) Val = Emitter._Sbfe(OpSize::i64Bit, 32, 0, Val).Node;
          B.WriteGPR(Rt, Val, (SizeBits == 0u) ? OpSize::i32Bit : OpSize::i64Bit, true);
        }
        // Load/Store Register (unsigned imm, pre/post/unscaled, reg-offset)
        else if (((Insn >> 27) & 7u) == 7u && !V) {
          bool IsUnsignedImm = (Insn >> 24) & 1u;
          OpSize MemSz = (SizeBits == 0u) ? OpSize::i8Bit
                       : (SizeBits == 1u) ? OpSize::i16Bit
                       : (SizeBits == 2u) ? OpSize::i32Bit
                                          : OpSize::i64Bit;
          uint32_t Scale = 1u << SizeBits;
          bool IsLoad = (Opc != 0u);
          bool SignExt64 = (Opc == 2u);
          bool SignExt32 = (Opc == 3u);
          Ref Base = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Addr = Base;
          bool Writeback = false;
          Ref NewBase = nullptr;

          if (IsUnsignedImm) {
            uint64_t Off = ((Insn >> 10) & 0xFFFu) * Scale;
            if (Off != 0) Addr = Emitter._Add(OpSize::i64Bit, Base, B.Const64(Off)).Node;
          } else if (((Insn >> 21) & 1u) == 1u && ((Insn >> 10) & 3u) == 2u) { // reg offset
            uint32_t Rm = (Insn >> 16) & 31u;
            uint32_t Option = (Insn >> 13) & 7u;
            bool S = (Insn >> 12) & 1u;
            Ref Off = B.ReadGPR(Rm, OpSize::i64Bit, true);
            if (Option == 2u) Off = Emitter._Bfe(OpSize::i64Bit, 32, 0, Off).Node;
            else if (Option == 6u) Off = Emitter._Sbfe(OpSize::i64Bit, 32, 0, Off).Node;
            if (S && SizeBits > 0) Off = Emitter._Lshl(OpSize::i64Bit, Off, B.Const64(SizeBits)).Node;
            Addr = Emitter._Add(OpSize::i64Bit, Base, Off).Node;
          } else {
            uint32_t Mode = (Insn >> 10) & 3u;
            int64_t Imm9 = SignExtend((Insn >> 12) & 0x1FFu, 9);
            NewBase = Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(Imm9))).Node;
            if (Mode == 0u || Mode == 3u) Addr = NewBase;
            Writeback = (Mode == 1u || Mode == 3u);
          }

          if (IsLoad) {
            Ref Val = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
            OpSize DstSz = (SizeBits == 3u || SignExt64) ? OpSize::i64Bit : OpSize::i32Bit;
            if (SignExt64 || SignExt32) {
              uint8_t W = static_cast<uint8_t>(Scale * 8u);
              Val = Emitter._Sbfe(DstSz, W, 0, Val).Node;
            }
            B.WriteGPR(Rt, Val, DstSz, true);
          } else {
            Emitter._StoreMem(RegClass::GPR, MemSz, B.ReadGPR(Rt, MemSz, true), Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1);
          }
          if (Writeback && NewBase) {
            B.WriteGPR(Rn, NewBase, OpSize::i64Bit, false);
          }
        }
        // SIMD/FP Load/Store (Q/D/S)
        else if (((Insn >> 27) & 7u) == 7u && V) {
          bool IsQ = ((Opc & 2u) != 0u) && SizeBits == 0u;
          OpSize MemSz = IsQ ? OpSize::i128Bit
                       : (SizeBits == 3u) ? OpSize::i64Bit
                       : (SizeBits == 2u) ? OpSize::i32Bit
                                          : OpSize::i128Bit;
          uint32_t Scale = IsQ ? 16u : (1u << SizeBits);
          bool IsLoad = (Opc & 1u) != 0u;
          Ref Base = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Addr = Base;
          if ((Insn >> 24) & 1u) {
            uint64_t Off = ((Insn >> 10) & 0xFFFu) * Scale;
            if (Off != 0) Addr = Emitter._Add(OpSize::i64Bit, Base, B.Const64(Off)).Node;
          }
          if (IsLoad) {
            Ref VVal = Emitter._LoadMem(RegClass::FPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
            B.WriteVec(Rt, VVal);
          } else {
            Emitter._StoreMem(RegClass::FPR, MemSz, B.ReadVec(Rt), Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1);
          }
        }
        // Atomics: LDADD/SWP/CAS
        else if (((Insn >> 24) & 0x3Fu) == 0x38u && ((Insn >> 21) & 1u) == 1u) {
          OpSize MemSz = (SizeBits == 3u) ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Rs = (Insn >> 16) & 31u;
          uint32_t OpcA = (Insn >> 12) & 7u;
          Ref Addr = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Val = B.ReadGPR(Rs, MemSz, true);
          Ref Old = nullptr;
          if (((Insn >> 10) & 0x3Fu) == 0x20u && OpcA == 0u) { // LDADD
            Old = Emitter._AtomicFetchAdd(MemSz, Val, Addr).Node;
          } else if (((Insn >> 10) & 0x3Fu) == 0x20u && OpcA == 0x8u) { // SWP
            Old = Emitter._AtomicSwap(MemSz, Val, Addr).Node;
          }
          if (Old) B.WriteGPR(Rt, Old, MemSz, true);
        } else if (((Insn >> 24) & 0x3Fu) == 0x08u && ((Insn >> 21) & 1u) == 1u) { // CAS
          OpSize MemSz = (SizeBits == 3u) ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Rs = (Insn >> 16) & 31u;
          Ref Addr = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Exp = B.ReadGPR(Rs, MemSz, true);
          Ref Des = B.ReadGPR(Rt, MemSz, true);
          Ref Old = Emitter._CAS(MemSz, Exp, Des, Addr).Node;
          B.WriteGPR(Rs, Old, MemSz, true);
        } else if (((Insn >> 24) & 0x3Fu) == 0x08u && ((Insn >> 21) & 1u) == 0u) { // LDAXR / LDXR / STLXR / STXR
          OpSize MemSz = (SizeBits == 3u) ? OpSize::i64Bit
                       : (SizeBits == 2u) ? OpSize::i32Bit
                       : (SizeBits == 1u) ? OpSize::i16Bit
                                          : OpSize::i8Bit;
          bool IsLoad = (Insn >> 22) & 1u;
          uint32_t Rs = (Insn >> 16) & 31u;
          Ref Addr = B.ReadGPR(Rn, OpSize::i64Bit, false);
          if (IsLoad) {
            Emitter._Fence(FenceType::LoadStore);
            Ref Val = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
            B.WriteGPR(Rt, Val, MemSz, true);
          } else {
            Emitter._Fence(FenceType::LoadStore);
            Emitter._StoreMem(RegClass::GPR, MemSz, B.ReadGPR(Rt, MemSz, true), Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1);
            Emitter._Fence(FenceType::LoadStore);
            B.WriteGPR(Rs, B.Zero(OpSize::i32Bit), OpSize::i32Bit, true);
          }
        }
      }

      // ---------------------------------------------------------------
      // 5. NEON SIMD & Scalar FP Core
      // ---------------------------------------------------------------
      else if ((Op0 & 0x7u) == 0x7u && ((Insn >> 28) & 1u) == 0u && ((Insn >> 24) & 1u) == 0u) {
        bool Q = (Insn >> 30) & 1u;
        bool U = (Insn >> 29) & 1u;
        uint32_t SizeBits = (Insn >> 22) & 3u;
        uint32_t Rm = (Insn >> 16) & 31u;
        uint32_t Opc5 = (Insn >> 11) & 0x1Fu;
        uint32_t Rn = (Insn >> 5) & 31u;
        uint32_t Rd = Insn & 31u;
        OpSize RegSz = Q ? OpSize::i128Bit : OpSize::i64Bit;
        OpSize ElemSz = (SizeBits == 0u) ? OpSize::i8Bit
                      : (SizeBits == 1u) ? OpSize::i16Bit
                      : (SizeBits == 2u) ? OpSize::i32Bit
                                         : OpSize::i64Bit;
        if (((Insn >> 21) & 1u) == 1u && ((Insn >> 10) & 1u) == 1u) { // 3-same
          Ref V1 = B.ReadVec(Rn);
          Ref V2 = B.ReadVec(Rm);
          Ref Res = nullptr;
          if (Opc5 == 0x10u && !U) Res = Emitter._VAdd(RegSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x10u && U) Res = Emitter._VSub(RegSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x13u && !U) Res = Emitter._VMul(RegSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x03u && !U && SizeBits == 0u) Res = Emitter._VAnd(RegSz, V1, V2).Node;
          else if (Opc5 == 0x03u && !U && SizeBits == 2u) Res = Emitter._VOr(RegSz, V1, V2).Node;
          else if (Opc5 == 0x03u && U && SizeBits == 0u) Res = Emitter._VXor(RegSz, V1, V2).Node;
          else if (Opc5 == 0x11u && U) Res = Emitter._VCMPEQ(RegSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x06u && !U) Res = Emitter._VCMPGT(RegSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x06u && U) Res = Emitter._VUCMPGT(RegSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x1Au) { // Vector Float Add/Sub
            OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            bool IsSub = (SizeBits >> 1) & 1u;
            if (!U) Res = IsSub ? Emitter._VFSub(RegSz, FElem, V1, V2).Node : Emitter._VFAdd(RegSz, FElem, V1, V2).Node;
          } else if (Opc5 == 0x1Bu && U && (SizeBits & 2u) == 0u) { // Vector FMUL
            OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            Res = Emitter._VFMul(RegSz, FElem, V1, V2).Node;
          } else if (Opc5 == 0x1Fu && U && (SizeBits & 2u) == 0u) { // Vector FDIV
            OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            Res = Emitter._VFDiv(RegSz, FElem, V1, V2).Node;
          }
          if (Res) B.WriteVec(Rd, Res);
        } else if (((Insn >> 24) & 0x3Fu) == 0x0Eu && ((Insn >> 10) & 0x3Fu) == 0x0Eu && ((Insn >> 21) & 1u) == 0u) { // ZIP1
          B.WriteVec(Rd, Emitter._VZip(RegSz, ElemSz, B.ReadVec(Rn), B.ReadVec(Rm)).Node);
        } else if ((Insn & 0xBF208400u) == 0x2E000000u) { // EXT
          uint32_t Imm4 = (Insn >> 11) & 0xFu;
          B.WriteVec(Rd, Emitter._VExtr(RegSz, OpSize::i8Bit, B.ReadVec(Rn), B.ReadVec(Rm), static_cast<uint8_t>(Imm4)).Node);
        }
      }
      // Scalar FP (Data processing - scalar floating-point & conversion)
      else if ((Op0 & 0x7u) == 0x7u && ((Insn >> 28) & 1u) == 0u && ((Insn >> 24) & 1u) == 1u) {
        uint32_t FType = (Insn >> 22) & 3u;
        OpSize FpSz = (FType == 1u) ? OpSize::i64Bit : OpSize::i32Bit;
        uint32_t Rm = (Insn >> 16) & 31u;
        uint32_t Rn = (Insn >> 5) & 31u;
        uint32_t Rd = Insn & 31u;
        if ((Insn & 0x5F200C00u) == 0x1E200800u && (FType == 0u || FType == 1u)) { // FP 2-source: FADD/FSUB/FMUL/FDIV
          uint32_t Opc = (Insn >> 12) & 0xFu;
          Ref V1 = B.ReadVec(Rn);
          Ref V2 = B.ReadVec(Rm);
          Ref Res = nullptr;
          if (Opc == 0u) Res = Emitter._VFMulScalarInsert(OpSize::i128Bit, FpSz, V1, V2, true).Node;
          else if (Opc == 1u) Res = Emitter._VFDivScalarInsert(OpSize::i128Bit, FpSz, V1, V2, true).Node;
          else if (Opc == 2u) Res = Emitter._VFAddScalarInsert(OpSize::i128Bit, FpSz, V1, V2, true).Node;
          else if (Opc == 3u) Res = Emitter._VFSubScalarInsert(OpSize::i128Bit, FpSz, V1, V2, true).Node;
          if (Res) B.WriteVec(Rd, Res);
        } else if ((Insn & 0x5F207C00u) == 0x1E204000u && (FType == 0u || FType == 1u)) { // FP 1-source
          uint32_t Opc = (Insn >> 15) & 0x3Fu;
          Ref V1 = B.ReadVec(Rn);
          if (Opc == 0u) B.WriteVec(Rd, Emitter._VMov(OpSize::i128Bit, V1).Node); // FMOV
          else if (Opc == 3u) B.WriteVec(Rd, Emitter._VFSqrtScalarInsert(OpSize::i128Bit, FpSz, V1, V1, true).Node); // FSQRT
          else if (Opc == 4u && FType == 1u) B.WriteVec(Rd, Emitter._Float_FToF(OpSize::i32Bit, OpSize::i64Bit, V1, true).Node); // FCVT S, D
          else if (Opc == 5u && FType == 0u) B.WriteVec(Rd, Emitter._Float_FToF(OpSize::i64Bit, OpSize::i32Bit, V1, true).Node); // FCVT D, S
        } else if ((Insn & 0x7F200000u) == 0x1E200000u && ((Insn >> 10) & 0x3Fu) == 0u && (FType == 0u || FType == 1u)) {
          // SCVTF / FCVTZS / FMOV (GPR <-> FP)
          bool Is64 = (Insn >> 31) & 1u;
          OpSize GprSz = Is64 ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Rmode = (Insn >> 19) & 3u;
          uint32_t Opc = (Insn >> 16) & 7u;
          if (Rmode == 0u && Opc == 2u) { // SCVTF
            Ref S1 = B.ReadGPR(Rn, GprSz, true);
            B.WriteVec(Rd, Emitter._Float_FromGPR_S(FpSz, GprSz, S1).Node);
          } else if (Rmode == 3u && Opc == 0u) { // FCVTZS
            Ref V1 = B.ReadVec(Rn);
            B.WriteGPR(Rd, Emitter._Float_ToGPR_ZS(GprSz, FpSz, V1, true).Node, GprSz, true);
          } else if (Rmode == 0u && Opc == 6u) { // FMOV Xd/Wd, Dn/Sn
            B.WriteGPR(Rd, Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, B.ReadVec(Rn), 0).Node, GprSz, true);
          } else if (Rmode == 0u && Opc == 7u) { // FMOV Dd/Sd, Xn/Wn
            B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node, B.ReadGPR(Rn, GprSz, true)).Node);
          }
        }
      }

      PC += 4;
      if (BlockMap.count(PC)) {
        B.FlushAll();
        Emitter._Jump(BlockMap[PC]);
        Terminated = true;
      }
    }
  }

  for (const auto& [TargetPC, ExitBlk] : DeferredExitBlocks) {
    Emitter.SetCurrentCodeBlock(ExitBlk);
    IRBlockBuilder B(Emitter, OpSize::i64Bit);
    B.EmitExit(TargetPC);
  }

  return true;
}

} // namespace FEXCore::Frontend
