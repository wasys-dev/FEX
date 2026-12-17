// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/Arm32/OpcodeDispatcher.h"
#include "Interface/Core/Frontends/Arm32/Decoder.h"
#include "Interface/Core/Frontends/Arm32/Frontend.h"
#include "Interface/Core/Frontends/IRBlockBuilder.h"

#include "Interface/IR/IREmitter.h"

#include <FEXCore/IR/IR.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <vector>

namespace FEXCore::Frontend {
namespace {

using namespace FEXCore::IR;
using namespace FEXCore::Frontend::Arm32;

void EmitArmALU(IREmitter& Emitter, IRBlockBuilder& B, uint32_t Opcode, bool SetFlags,
                uint32_t Rd, Ref S1, Ref S2) {
  constexpr OpSize Sz = OpSize::i32Bit;
  switch (Opcode) {
  case 0x0: // AND
    if (SetFlags) B.WriteGPR(Rd, Emitter._AndWithFlags(Sz, S1, S2).Node, Sz);
    else B.WriteGPR(Rd, Emitter._And(Sz, S1, S2).Node, Sz);
    break;
  case 0x1: // EOR
    if (SetFlags) {
      Ref R = Emitter._Xor(Sz, S1, S2).Node;
      Emitter._TestNZ(Sz, R, R);
      B.WriteGPR(Rd, R, Sz);
    } else {
      B.WriteGPR(Rd, Emitter._Xor(Sz, S1, S2).Node, Sz);
    }
    break;
  case 0x2: // SUB
    if (SetFlags) B.WriteGPR(Rd, Emitter._SubWithFlags(Sz, S1, S2).Node, Sz);
    else B.WriteGPR(Rd, Emitter._Sub(Sz, S1, S2).Node, Sz);
    break;
  case 0x3: // RSB
    if (SetFlags) B.WriteGPR(Rd, Emitter._SubWithFlags(Sz, S2, S1).Node, Sz);
    else B.WriteGPR(Rd, Emitter._Sub(Sz, S2, S1).Node, Sz);
    break;
  case 0x4: // ADD
    if (SetFlags) B.WriteGPR(Rd, Emitter._AddWithFlags(Sz, S1, S2).Node, Sz);
    else B.WriteGPR(Rd, Emitter._Add(Sz, S1, S2).Node, Sz);
    break;
  case 0x5: // ADC
    B.WriteGPR(Rd, SetFlags ? Emitter._AdcWithFlags(Sz, S1, S2).Node : Emitter._Adc(Sz, S1, S2).Node, Sz);
    break;
  case 0x8: // TST
    Emitter._TestNZ(Sz, S1, S2);
    break;
  case 0x9: { // TEQ
    Ref R = Emitter._Xor(Sz, S1, S2).Node;
    Emitter._TestNZ(Sz, R, R);
    break;
  }
  case 0xA: // CMP
    Emitter._SubNZCV(Sz, S1, S2);
    break;
  case 0xB: // CMN
    Emitter._AddNZCV(Sz, S1, S2);
    break;
  case 0xC: // ORR
    if (SetFlags) {
      Ref R = Emitter._Or(Sz, S1, S2).Node;
      Emitter._TestNZ(Sz, R, R);
      B.WriteGPR(Rd, R, Sz);
    } else {
      B.WriteGPR(Rd, Emitter._Or(Sz, S1, S2).Node, Sz);
    }
    break;
  case 0xD: // MOV
    if (SetFlags) {
      Emitter._TestNZ(Sz, S2, S2);
    }
    B.WriteGPR(Rd, S2, Sz);
    break;
  case 0xE: { // BIC
    Ref NS2 = Emitter._Not(Sz, S2).Node;
    if (SetFlags) B.WriteGPR(Rd, Emitter._AndWithFlags(Sz, S1, NS2).Node, Sz);
    else B.WriteGPR(Rd, Emitter._And(Sz, S1, NS2).Node, Sz);
    break;
  }
  case 0xF: { // MVN
    Ref NS2 = Emitter._Not(Sz, S2).Node;
    if (SetFlags) Emitter._TestNZ(Sz, NS2, NS2);
    B.WriteGPR(Rd, NS2, Sz);
    break;
  }
  default:
    break;
  }
}

} // namespace



bool EmitArm32RegionToIR(IREmitter& Emitter,
                         const uint8_t* Code,
                         size_t CodeSize,
                         uint64_t BasePC,
                         uint64_t EntryPC,
                         uint32_t MaxInstructions,
                         bool IsThumb,
                         uint32_t& OutDecodedInsns) {
  OutDecodedInsns = 0;
  std::vector<uint64_t> SortedStarts = DiscoverArm32Blocks(Code, CodeSize, BasePC, EntryPC, MaxInstructions, IsThumb);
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

  for (uint64_t StartPC : SortedStarts) {
    Emitter.SetCurrentCodeBlock(BlockMap[StartPC]);
    IRBlockBuilder B(Emitter, OpSize::i32Bit);
    B.ResetBlockCache();

    uint64_t PC = StartPC;
    bool Terminated = false;
    uint32_t ItState = 0; // Thumb IT block condition/mask

    while (!Terminated) {
      bool Ok = false;
      constexpr OpSize Sz = OpSize::i32Bit;

      if (!IsThumb) {
        uint32_t Insn = ReadU32(Code, CodeSize, BasePC, PC, Ok);
        if (!Ok) { B.EmitExit(PC); Terminated = true; break; }
        Emitter._GuestOpcode(static_cast<uint32_t>(PC - EntryPC));
        ++OutDecodedInsns;

        uint32_t Cond = (Insn >> 28) & 0xFu;
        // SVC
        if ((Insn & 0x0F000000u) == 0x0F000000u) {
          Emitter._StoreContextGPR(OpSize::i64Bit, B.ZeroExtend64(B.ReadGPR(7, Sz)), CPUStateOffsets::SyscallNr);
          for (uint32_t A = 0; A < 6; ++A) {
            Emitter._StoreContextGPR(OpSize::i64Bit, B.ZeroExtend64(B.ReadGPR(A, Sz)), CPUStateOffsets::SyscallArgOffset(A));
          }
          Emitter._StoreContextGPR(OpSize::i64Bit, B.Const64(PC + 4), CPUStateOffsets::RIP);
          B.FlushAll();
          Emitter._Syscall();
          Terminated = true;
          break;
        }
        // B / BL
        if ((Insn & 0x0E000000u) == 0x0A000000u) {
          bool Link = (Insn >> 24) & 1u;
          int32_t Off = SignExtend32(Insn & 0x00FFFFFFu, 24) << 2;
          uint64_t Target = static_cast<uint64_t>(static_cast<uint32_t>(PC + 8 + Off));
          if (Link) B.WriteGPR(14, B.Const32(static_cast<uint32_t>(PC + 4)), Sz);
          B.FlushAll();
          if (Cond == 0xEu) {
            auto It = BlockMap.find(Target);
            if (It != BlockMap.end()) Emitter._Jump(It->second);
            else B.EmitExit(Target);
          } else {
            Ref TBlk = GetOrCreateExitBlock(Target);
            Ref FBlk = GetOrCreateExitBlock(PC + 4);
            Emitter._CondJump(Emitter.Invalid(), Emitter.Invalid(), TBlk, FBlk, MapArmCond(Cond), Sz, true);
          }
          Terminated = true;
          break;
        }
        // BX / BLX Rm
        if ((Insn & 0x0FFFFFF0u) == 0x012FFF10u || (Insn & 0x0FFFFFF0u) == 0x012FFF30u) {
          bool Link = ((Insn >> 4) & 0xFu) == 3u;
          uint32_t Rm = Insn & 0xFu;
          Ref Target = Emitter._And(Sz, B.ReadGPR(Rm, Sz), B.Const32(~1u)).Node;
          if (Cond == 0xEu) {
            if (Link) B.WriteGPR(14, B.Const32(static_cast<uint32_t>(PC + 4)), Sz);
            B.EmitDynamicExit(Target);
          } else {
            B.FlushAll();
            Ref OrigBlock = Emitter.GetCurrentBlock();
            Ref OrigCursor = Emitter.GetWriteCursor();
            Ref FBlk = GetOrCreateExitBlock(PC + 4);
            Ref TBlk = Emitter.CreateCodeNode(false, 0).Node;
            Emitter.LinkCodeBlocks(LastBlock, TBlk);
            LastBlock = TBlk;
            Emitter.SetCurrentCodeBlock(OrigBlock);
            Emitter.SetWriteCursor(OrigCursor);
            Emitter._CondJump(Emitter.Invalid(), Emitter.Invalid(), TBlk, FBlk, MapArmCond(Cond), Sz, true);
            Emitter.SetCurrentCodeBlock(TBlk);
            IRBlockBuilder TB(Emitter, Sz);
            TB.ResetBlockCache();
            Ref DynTarget = Emitter._And(Sz, TB.ReadGPR(Rm, Sz), TB.Const32(~1u)).Node;
            if (Link) TB.WriteGPR(14, TB.Const32(static_cast<uint32_t>(PC + 4)), Sz);
            TB.EmitDynamicExit(DynTarget);
          }
          Terminated = true;
          break;
        }
        // UXTB / UXTH / SXTB / SXTH (Rn == 15) and UXTAB / UXTAH / SXTAB / SXTAH (Rn != 15)
        if ((Insn & 0x0FA000F0u) == 0x06A00070u) {
          bool IsUnsigned = (Insn >> 22) & 1u;
          bool IsHalf = (Insn >> 20) & 1u;
          uint32_t Rn = (Insn >> 16) & 0xFu;
          uint32_t Rd = (Insn >> 12) & 0xFu;
          uint32_t Rot = ((Insn >> 10) & 3u) * 8u;
          uint32_t Rm = Insn & 0xFu;
          Ref S1 = B.ReadGPR(Rm, Sz);
          if (Rot != 0u) S1 = Emitter._Ror(Sz, S1, B.Const32(Rot)).Node;
          uint8_t W = IsHalf ? 16u : 8u;
          Ref Res = IsUnsigned ? Emitter._Bfe(Sz, W, 0, S1).Node
                               : Emitter._Sbfe(Sz, W, 0, S1).Node;
          if (Rn != 15u) {
            Res = Emitter._Add(Sz, B.ReadGPR(Rn, Sz), Res).Node;
          }
          if (Cond == 0xEu) {
            B.WriteGPR(Rd, Res, Sz);
          } else {
            B.WriteGPR(Rd, Emitter._NZCVSelect(Sz, MapArmCond(Cond), Res, B.ReadGPR(Rd, Sz)).Node, Sz);
          }
        } else
          // CLZ
          if ((Insn & 0x0FFF0FF0u) == 0x016F0F10u) {
          uint32_t Rd = (Insn >> 12) & 0xFu;
          uint32_t Rm = Insn & 0xFu;
          Ref S1 = B.ReadGPR(Rm, Sz);
          Ref Msb = Emitter._FindMSB(Sz, S1).Node;
          Ref Clz = Emitter._Sub(Sz, B.Const32(31u), Msb).Node;
          B.WriteGPR(Rd, Emitter._Select(Sz, Sz, CondClass::EQ, S1, B.Zero(Sz), B.Const32(32u), Clz).Node, Sz);
        }
        // LDREX / STREX
        else if ((Insn & 0x0FF00FF0u) == 0x01900F90u) { // LDREX
          uint32_t Rn = (Insn >> 16) & 0xFu;
          uint32_t Rt = (Insn >> 12) & 0xFu;
          Emitter._Fence(FenceType::LoadStore);
          B.WriteGPR(Rt, Emitter._LoadMem(RegClass::GPR, Sz, B.ReadGPR(Rn, Sz), Emitter.Invalid(), Sz, MemOffsetType::SXTX, 1).Node, Sz);
        } else if ((Insn & 0x0FF00FF0u) == 0x01800F90u) { // STREX
          uint32_t Rn = (Insn >> 16) & 0xFu;
          uint32_t Rd = (Insn >> 12) & 0xFu;
          uint32_t Rt = Insn & 0xFu;
          Emitter._Fence(FenceType::LoadStore);
          Emitter._StoreMem(RegClass::GPR, Sz, B.ReadGPR(Rt, Sz), B.ReadGPR(Rn, Sz), Emitter.Invalid(), Sz, MemOffsetType::SXTX, 1);
          Emitter._Fence(FenceType::LoadStore);
          B.WriteGPR(Rd, B.Zero(Sz), Sz);
        }
        // UBFX / SBFX
        else if ((Insn & 0x0FA00070u) == 0x07A00050u) {
          bool IsUnsigned = (Insn >> 22) & 1u;
          uint32_t WidthM1 = (Insn >> 16) & 0x1Fu;
          uint32_t Rd = (Insn >> 12) & 0xFu;
          uint32_t Lsb = (Insn >> 7) & 0x1Fu;
          uint32_t Rn = Insn & 0xFu;
          Ref S1 = B.ReadGPR(Rn, Sz);
          Ref Res = IsUnsigned ? Emitter._Bfe(Sz, WidthM1 + 1u, Lsb, S1).Node
                               : Emitter._Sbfe(Sz, WidthM1 + 1u, Lsb, S1).Node;
          B.WriteGPR(Rd, Res, Sz);
        }
        // UMULL / SMULL
        else if ((Insn & 0x0FA000F0u) == 0x00800090u) {
          bool IsSigned = (Insn >> 22) & 1u;
          uint32_t RdHi = (Insn >> 16) & 0xFu;
          uint32_t RdLo = (Insn >> 12) & 0xFu;
          uint32_t Rm = (Insn >> 8) & 0xFu;
          uint32_t Rn = Insn & 0xFu;
          Ref S1 = IsSigned ? Emitter._Sbfe(OpSize::i64Bit, 32, 0, B.ReadGPR(Rn, Sz)).Node
                            : Emitter._Bfe(OpSize::i64Bit, 32, 0, B.ReadGPR(Rn, Sz)).Node;
          Ref S2 = IsSigned ? Emitter._Sbfe(OpSize::i64Bit, 32, 0, B.ReadGPR(Rm, Sz)).Node
                            : Emitter._Bfe(OpSize::i64Bit, 32, 0, B.ReadGPR(Rm, Sz)).Node;
          Ref Prod64 = Emitter._Mul(OpSize::i64Bit, S1, S2).Node;
          B.WriteGPR(RdLo, Emitter._Bfe(OpSize::i32Bit, 32, 0, Prod64).Node, Sz);
          B.WriteGPR(RdHi, Emitter._Bfe(OpSize::i32Bit, 32, 0, Emitter._Lshr(OpSize::i64Bit, Prod64, B.Const64(32)).Node).Node, Sz);
        }
        // MOVW / MOVT
        else if ((Insn & 0x0FB00000u) == 0x03000000u) {
          bool IsMovt = (Insn >> 22) & 1u;
          uint32_t Rd = (Insn >> 12) & 0xFu;
          uint32_t Imm16 = (((Insn >> 16) & 0xFu) << 12) | (Insn & 0xFFFu);
          if (!IsMovt) {
            B.WriteGPR(Rd, B.Const32(Imm16), Sz);
          } else {
            Ref Low = Emitter._And(Sz, B.ReadGPR(Rd, Sz), B.Const32(0xFFFFu)).Node;
            B.WriteGPR(Rd, Emitter._Or(Sz, Low, B.Const32(Imm16 << 16)).Node, Sz);
          }
        }
        // MUL / MLA / MLS
        else if ((Insn & 0x0FC000F0u) == 0x00000090u || (Insn & 0x0FE000F0u) == 0x00200090u ||
                 (Insn & 0x0FF000F0u) == 0x00600090u) {
          uint32_t Rd = (Insn >> 16) & 0xFu;
          uint32_t Ra = (Insn >> 12) & 0xFu;
          uint32_t Rm = (Insn >> 8) & 0xFu;
          uint32_t Rn = Insn & 0xFu;
          Ref Prod = Emitter._Mul(Sz, B.ReadGPR(Rn, Sz), B.ReadGPR(Rm, Sz)).Node;
          if ((Insn & 0x0FF000F0u) == 0x00600090u) { // MLS
            B.WriteGPR(Rd, Emitter._Sub(Sz, B.ReadGPR(Ra, Sz), Prod).Node, Sz);
          } else if ((Insn >> 21) & 1u) { // MLA
            B.WriteGPR(Rd, Emitter._Add(Sz, B.ReadGPR(Ra, Sz), Prod).Node, Sz);
          } else {
            B.WriteGPR(Rd, Prod, Sz);
          }
        }
        // Data processing (imm or reg)
        else if ((Insn & 0x0C000000u) == 0x00000000u) {
          bool IBit = (Insn >> 25) & 1u;
          uint32_t Opcode = (Insn >> 21) & 0xFu;
          bool SBit = (Insn >> 20) & 1u;
          uint32_t Rn = (Insn >> 16) & 0xFu;
          uint32_t Rd = (Insn >> 12) & 0xFu;
          Ref S1 = (Rn == 15u) ? B.Const32(static_cast<uint32_t>(PC + 8)) : B.ReadGPR(Rn, Sz);
          Ref S2 = nullptr;
          if (IBit) {
            uint32_t Imm8 = Insn & 0xFFu;
            uint32_t Rot = ((Insn >> 8) & 0xFu) * 2u;
            S2 = B.Const32(Ror32(Imm8, Rot));
          } else {
            uint32_t Rm = Insn & 0xFu;
            uint32_t ShiftType = (Insn >> 5) & 3u;
            uint32_t ShiftAmt = (Insn >> 7) & 0x1Fu;
            S2 = (Rm == 15u) ? B.Const32(static_cast<uint32_t>(PC + 8)) : B.ReadGPR(Rm, Sz);
            if (ShiftAmt != 0) {
              Ref Sh = B.Const32(ShiftAmt);
              S2 = (ShiftType == 0u) ? Emitter._Lshl(Sz, S2, Sh).Node
                 : (ShiftType == 1u) ? Emitter._Lshr(Sz, S2, Sh).Node
                 : (ShiftType == 2u) ? Emitter._Ashr(Sz, S2, Sh).Node
                                     : Emitter._Ror(Sz, S2, Sh).Node;
            }
          }
          if (Cond == 0xEu || Opcode == 0xAu || Opcode == 0x8u) {
            EmitArmALU(Emitter, B, Opcode, SBit, Rd, S1, S2);
          } else {
            Ref OldRd = B.ReadGPR(Rd, Sz);
            EmitArmALU(Emitter, B, Opcode, SBit, Rd, S1, S2);
            if (Opcode != 0xAu && Opcode != 0x8u && Opcode != 0x9u && Opcode != 0xBu) {
              Ref NewRd = B.ReadGPR(Rd, Sz);
              B.WriteGPR(Rd, Emitter._NZCVSelect(Sz, MapArmCond(Cond), NewRd, OldRd).Node, Sz);
            }
          }
        }
        // Single data transfer: LDR/STR/LDRB/STRB (imm)
        else if ((Insn & 0x0C000000u) == 0x04000000u) {
          bool P = (Insn >> 24) & 1u;
          bool U = (Insn >> 23) & 1u;
          bool Byte = (Insn >> 22) & 1u;
          bool W = (Insn >> 21) & 1u;
          bool L = (Insn >> 20) & 1u;
          uint32_t Rn = (Insn >> 16) & 0xFu;
          uint32_t Rt = (Insn >> 12) & 0xFu;
          int32_t Off = static_cast<int32_t>(Insn & 0xFFFu);
          if (!U) Off = -Off;
          Ref Base = (Rn == 15u) ? B.Const32(static_cast<uint32_t>(PC + 8)) : B.ReadGPR(Rn, Sz);
          Ref NewBase = (Off == 0) ? Base : Emitter._Add(Sz, Base, B.Const32(static_cast<uint32_t>(Off))).Node;
          Ref Addr = P ? NewBase : Base;
          OpSize MemSz = Byte ? OpSize::i8Bit : OpSize::i32Bit;
          if (L) {
            Ref Val = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
            B.WriteGPR(Rt, Val, Sz);
          } else {
            Emitter._StoreMem(RegClass::GPR, MemSz, B.ReadGPR(Rt, MemSz), Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1);
          }
          if ((!P || W) && Rn != 15u) B.WriteGPR(Rn, NewBase, Sz);
        }
        // LDM / STM (PUSH/POP)
        else if ((Insn & 0x0E000000u) == 0x08000000u) {
          bool P = (Insn >> 24) & 1u;
          bool U = (Insn >> 23) & 1u;
          bool W = (Insn >> 21) & 1u;
          bool L = (Insn >> 20) & 1u;
          uint32_t Rn = (Insn >> 16) & 0xFu;
          uint32_t RegList = Insn & 0xFFFFu;
          uint32_t Count = static_cast<uint32_t>(__builtin_popcount(RegList));
          Ref Base = B.ReadGPR(Rn, Sz);
          int32_t StartOff = U ? (P ? 4 : 0) : (-static_cast<int32_t>(Count) * 4 + (P ? 0 : 4));
          Ref PcVal = nullptr;
          for (uint32_t R = 0, Idx = 0; R < 16u; ++R) {
            if ((RegList & (1u << R)) == 0) continue;
            Ref Addr = Emitter._Add(Sz, Base, B.Const32(static_cast<uint32_t>(StartOff + static_cast<int32_t>(Idx) * 4))).Node;
            if (L) {
              Ref Val = Emitter._LoadMem(RegClass::GPR, Sz, Addr, Emitter.Invalid(), Sz, MemOffsetType::SXTX, 1).Node;
              if (R == 15u) { PcVal = Val; }
              else B.WriteGPR(R, Val, Sz);
            } else {
              Emitter._StoreMem(RegClass::GPR, Sz, B.ReadGPR(R, Sz), Addr, Emitter.Invalid(), Sz, MemOffsetType::SXTX, 1);
            }
            ++Idx;
          }
          if (W) {
            int32_t Delta = U ? static_cast<int32_t>(Count) * 4 : -static_cast<int32_t>(Count) * 4;
            B.WriteGPR(Rn, Emitter._Add(Sz, Base, B.Const32(static_cast<uint32_t>(Delta))).Node, Sz);
          }
          if (PcVal) {
            B.EmitDynamicExit(Emitter._And(Sz, PcVal, B.Const32(~1u)).Node);
            break;
          }
        }
        PC += 4;
      } else {
        // Thumb (T16 + T32)
        uint16_t Hw1 = ReadU16(Code, CodeSize, BasePC, PC, Ok);
        if (!Ok) { B.EmitExit(PC); Terminated = true; break; }
        Emitter._GuestOpcode(static_cast<uint32_t>(PC - EntryPC));
        ++OutDecodedInsns;

        bool Is32 = ((Hw1 >> 11) >= 0x1Du);
        uint32_t Len = Is32 ? 4u : 2u;
        uint32_t ActiveCond = 0xEu;
        if (ItState != 0) {
          ActiveCond = (ItState >> 4) & 0xFu;
          uint32_t Mask = ItState & 0xFu;
          Mask = (Mask << 1) & 0xFu;
          if (Mask == 0u) ItState = 0u;
          else ItState = ((ActiveCond & 0xEu) | ((Mask >> 3) & 1u)) << 4 | Mask;
        }

        if (!Is32) {
          if ((Hw1 & 0xFF00u) == 0xDF00u) { // SVC
            Emitter._StoreContextGPR(OpSize::i64Bit, B.ZeroExtend64(B.ReadGPR(7, Sz)), CPUStateOffsets::SyscallNr);
            for (uint32_t A = 0; A < 6; ++A) {
              Emitter._StoreContextGPR(OpSize::i64Bit, B.ZeroExtend64(B.ReadGPR(A, Sz)), CPUStateOffsets::SyscallArgOffset(A));
            }
            Emitter._StoreContextGPR(OpSize::i64Bit, B.Const64(PC + 2), CPUStateOffsets::RIP);
            B.FlushAll();
            Emitter._Syscall();
            Terminated = true;
            break;
          }
          if ((Hw1 & 0xFF00u) == 0xBF00u && (Hw1 & 0xFu) != 0u) { // IT
            ItState = Hw1 & 0xFFu;
          } else if ((Hw1 & 0xF500u) == 0xB100u) { // CBZ/CBNZ
            bool IsNz = (Hw1 >> 11) & 1u;
            uint32_t Rn = Hw1 & 7u;
            uint32_t Imm = (((Hw1 >> 9) & 1u) << 6) | (((Hw1 >> 3) & 0x1Fu) << 1);
            Ref Val = B.ReadGPR(Rn, Sz);
            B.FlushAll();
            Ref TBlk = GetOrCreateExitBlock(PC + 4 + Imm);
            Ref FBlk = GetOrCreateExitBlock(PC + 2);
            Emitter._CondJump(Val, B.Zero(Sz), TBlk, FBlk, IsNz ? CondClass::NEQ : CondClass::EQ, Sz, false);
            Terminated = true;
            break;
          } else if ((Hw1 & 0xF000u) == 0xD000u && ((Hw1 >> 8) & 0xFu) < 0xEu) { // T16 B.cond
            uint32_t Cond = (Hw1 >> 8) & 0xFu;
            int32_t Off = SignExtend32(Hw1 & 0xFFu, 8) << 1;
            uint64_t Target = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
            B.FlushAll();
            Ref TBlk = GetOrCreateExitBlock(Target);
            Ref FBlk = GetOrCreateExitBlock(PC + 2);
            Emitter._CondJump(Emitter.Invalid(), Emitter.Invalid(), TBlk, FBlk, MapArmCond(Cond), Sz, true);
            Terminated = true;
            break;
          } else if ((Hw1 & 0xF800u) == 0xE000u) { // T16 B
            int32_t Off = SignExtend32(Hw1 & 0x7FFu, 11) << 1;
            uint64_t Target = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
            B.FlushAll();
            auto It = BlockMap.find(Target);
            if (It != BlockMap.end()) Emitter._Jump(It->second);
            else B.EmitExit(Target);
            Terminated = true;
            break;
          } else if ((Hw1 & 0xFF00u) == 0x4700u) { // BX/BLX Rm
            bool Link = (Hw1 >> 7) & 1u;
            uint32_t Rm = (Hw1 >> 3) & 0xFu;
            Ref Target = Emitter._And(Sz, B.ReadGPR(Rm, Sz), B.Const32(~1u)).Node;
            if (Link) B.WriteGPR(14, B.Const32(static_cast<uint32_t>(PC + 2) | 1u), Sz);
            B.EmitDynamicExit(Target);
            Terminated = true;
            break;
          } else if ((Hw1 & 0xF800u) == 0x2000u) { // MOVS Rd, #imm8
            uint32_t Rd = (Hw1 >> 8) & 7u;
            uint32_t Imm = Hw1 & 0xFFu;
            EmitArmALU(Emitter, B, 0xD, ActiveCond == 0xEu, Rd, B.Zero(Sz), B.Const32(Imm));
          } else if ((Hw1 & 0xF800u) == 0x2800u) { // CMP Rn, #imm8
            uint32_t Rn = (Hw1 >> 8) & 7u;
            Emitter._SubNZCV(Sz, B.ReadGPR(Rn, Sz), B.Const32(Hw1 & 0xFFu));
          } else if ((Hw1 & 0xF800u) == 0x3000u || (Hw1 & 0xF800u) == 0x3800u) { // ADDS/SUBS Rd, #imm8
            bool Sub = (Hw1 >> 11) & 1u;
            uint32_t Rd = (Hw1 >> 8) & 7u;
            EmitArmALU(Emitter, B, Sub ? 0x2 : 0x4, ActiveCond == 0xEu, Rd, B.ReadGPR(Rd, Sz), B.Const32(Hw1 & 0xFFu));
          } else if ((Hw1 & 0xF800u) == 0x1800u) { // ADD/SUB reg/imm3
            uint32_t Op = (Hw1 >> 9) & 3u;
            uint32_t RmOrImm = (Hw1 >> 6) & 7u;
            uint32_t Rn = (Hw1 >> 3) & 7u;
            uint32_t Rd = Hw1 & 7u;
            Ref S2 = (Op & 2u) ? B.Const32(RmOrImm) : B.ReadGPR(RmOrImm, Sz);
            EmitArmALU(Emitter, B, (Op & 1u) ? 0x2 : 0x4, ActiveCond == 0xEu, Rd, B.ReadGPR(Rn, Sz), S2);
          } else if ((Hw1 & 0xFC00u) == 0x4400u) { // Special data: ADD/CMP/MOV high regs
            uint32_t Op = (Hw1 >> 8) & 3u;
            uint32_t Rd = ((Hw1 >> 4) & 8u) | (Hw1 & 7u);
            uint32_t Rm = (Hw1 >> 3) & 0xFu;
            if (Op == 0u) B.WriteGPR(Rd, Emitter._Add(Sz, B.ReadGPR(Rd, Sz), B.ReadGPR(Rm, Sz)).Node, Sz);
            else if (Op == 1u) Emitter._SubNZCV(Sz, B.ReadGPR(Rd, Sz), B.ReadGPR(Rm, Sz));
            else if (Op == 2u) B.WriteGPR(Rd, B.ReadGPR(Rm, Sz), Sz);
          } else if ((Hw1 & 0xFC00u) == 0x4000u) { // Data processing T16
            uint32_t Op = (Hw1 >> 6) & 0xFu;
            uint32_t Rm = (Hw1 >> 3) & 7u;
            uint32_t Rd = Hw1 & 7u;
            Ref S1 = B.ReadGPR(Rd, Sz), S2 = B.ReadGPR(Rm, Sz);
            bool SF = (ActiveCond == 0xEu);
            switch (Op) {
            case 0x0: EmitArmALU(Emitter, B, 0x0, SF, Rd, S1, S2); break; // AND
            case 0x1: EmitArmALU(Emitter, B, 0x1, SF, Rd, S1, S2); break; // EOR
            case 0x2: B.WriteGPR(Rd, Emitter._Lshl(Sz, S1, S2).Node, Sz); break; // LSL
            case 0x3: B.WriteGPR(Rd, Emitter._Lshr(Sz, S1, S2).Node, Sz); break; // LSR
            case 0x4: B.WriteGPR(Rd, Emitter._Ashr(Sz, S1, S2).Node, Sz); break; // ASR
            case 0x8: Emitter._TestNZ(Sz, S1, S2); break; // TST
            case 0x9: B.WriteGPR(Rd, Emitter._SubWithFlags(Sz, B.Zero(Sz), S2).Node, Sz); break; // RSB #0
            case 0xA: Emitter._SubNZCV(Sz, S1, S2); break; // CMP
            case 0xC: EmitArmALU(Emitter, B, 0xC, SF, Rd, S1, S2); break; // ORR
            case 0xD: B.WriteGPR(Rd, Emitter._Mul(Sz, S1, S2).Node, Sz); break; // MUL
            case 0xE: EmitArmALU(Emitter, B, 0xE, SF, Rd, S1, S2); break; // BIC
            case 0xF: EmitArmALU(Emitter, B, 0xF, SF, Rd, S1, S2); break; // MVN
            default: break;
            }
          } else if ((Hw1 & 0xE000u) == 0x0000u) { // T16 LSL/LSR/ASR imm5
            uint32_t Op = (Hw1 >> 11) & 3u;
            uint32_t Imm5 = (Hw1 >> 6) & 0x1Fu;
            uint32_t Rm = (Hw1 >> 3) & 7u;
            uint32_t Rd = Hw1 & 7u;
            Ref S1 = B.ReadGPR(Rm, Sz);
            Ref Res = S1;
            if (Op == 0u && Imm5 != 0) Res = Emitter._Lshl(Sz, S1, B.Const32(Imm5)).Node;
            else if (Op == 1u) Res = Emitter._Lshr(Sz, S1, B.Const32(Imm5 == 0 ? 32u : Imm5)).Node;
            else if (Op == 2u) Res = Emitter._Ashr(Sz, S1, B.Const32(Imm5 == 0 ? 32u : Imm5)).Node;
            B.WriteGPR(Rd, Res, Sz);
          } else if ((Hw1 & 0xF000u) == 0x6000u || (Hw1 & 0xF000u) == 0x7000u) { // LDR/STR/LDRB/STRB imm5
            bool Byte = (Hw1 & 0xF000u) == 0x7000u;
            bool L = (Hw1 >> 11) & 1u;
            uint32_t Imm5 = (Hw1 >> 6) & 0x1Fu;
            uint32_t Rn = (Hw1 >> 3) & 7u;
            uint32_t Rt = Hw1 & 7u;
            uint32_t Off = Byte ? Imm5 : (Imm5 * 4u);
            OpSize MemSz = Byte ? OpSize::i8Bit : OpSize::i32Bit;
            Ref Addr = Off == 0 ? B.ReadGPR(Rn, Sz) : Emitter._Add(Sz, B.ReadGPR(Rn, Sz), B.Const32(Off)).Node;
            if (L) B.WriteGPR(Rt, Emitter._LoadMem(RegClass::GPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node, Sz);
            else Emitter._StoreMem(RegClass::GPR, MemSz, B.ReadGPR(Rt, MemSz), Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1);
          } else if ((Hw1 & 0xFE00u) == 0xB400u || (Hw1 & 0xFE00u) == 0xBC00u) { // T16 PUSH / POP
            bool IsPop = (Hw1 >> 11) & 1u;
            bool Extra = (Hw1 >> 8) & 1u; // LR for push, PC for pop
            uint32_t Mask = (Hw1 & 0xFFu) | (Extra ? (IsPop ? (1u << 15) : (1u << 14)) : 0u);
            uint32_t Count = static_cast<uint32_t>(__builtin_popcount(Mask));
            Ref SP = B.ReadGPR(13, Sz);
            if (!IsPop) {
              Ref NewSP = Emitter._Sub(Sz, SP, B.Const32(Count * 4u)).Node;
              for (uint32_t R = 0, Idx = 0; R < 16u; ++R) {
                if ((Mask & (1u << R)) == 0) continue;
                Ref Addr = Emitter._Add(Sz, NewSP, B.Const32(Idx * 4u)).Node;
                Emitter._StoreMem(RegClass::GPR, Sz, B.ReadGPR(R, Sz), Addr, Emitter.Invalid(), Sz, MemOffsetType::SXTX, 1);
                ++Idx;
              }
              B.WriteGPR(13, NewSP, Sz);
            } else {
              for (uint32_t R = 0, Idx = 0; R < 16u; ++R) {
                if ((Mask & (1u << R)) == 0) continue;
                Ref Addr = Emitter._Add(Sz, SP, B.Const32(Idx * 4u)).Node;
                Ref Val = Emitter._LoadMem(RegClass::GPR, Sz, Addr, Emitter.Invalid(), Sz, MemOffsetType::SXTX, 1).Node;
                if (R == 15u) { B.WriteGPR(13, Emitter._Add(Sz, SP, B.Const32(Count * 4u)).Node, Sz); B.EmitDynamicExit(Val); Terminated = true; }
                else B.WriteGPR(R, Val, Sz);
                ++Idx;
              }
              if (!Terminated) B.WriteGPR(13, Emitter._Add(Sz, SP, B.Const32(Count * 4u)).Node, Sz);
              else break;
            }
          }
        } else {
          // T32
          uint16_t Hw2 = ReadU16(Code, CodeSize, BasePC, PC + 2, Ok);
          if (!Ok) { B.EmitExit(PC); Terminated = true; break; }
          if ((Hw1 & 0xF800u) == 0xF000u && (Hw2 & 0x8000u) == 0x8000u) {
            uint32_t S = (Hw1 >> 10) & 1u;
            if ((Hw2 & 0xD000u) == 0x9000u) { // B.W
              uint32_t J1 = (Hw2 >> 13) & 1u, J2 = (Hw2 >> 11) & 1u;
              uint32_t I1 = ~(J1 ^ S) & 1u, I2 = ~(J2 ^ S) & 1u;
              int32_t Off = SignExtend32((S << 24) | (I1 << 23) | (I2 << 22) | ((Hw1 & 0x3FFu) << 12) | ((Hw2 & 0x7FFu) << 1), 25);
              uint64_t Target = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
              B.FlushAll();
              auto It = BlockMap.find(Target);
              if (It != BlockMap.end()) Emitter._Jump(It->second);
              else B.EmitExit(Target);
              Terminated = true; break;
            }
            if ((Hw2 & 0xD000u) == 0x8000u && ((Hw1 >> 6) & 0xFu) < 0xEu) { // B.cond.W
              uint32_t Cond = (Hw1 >> 6) & 0xFu;
              uint32_t J1 = (Hw2 >> 13) & 1u, J2 = (Hw2 >> 11) & 1u;
              int32_t Off = SignExtend32((S << 20) | (J2 << 19) | (J1 << 18) | ((Hw1 & 0x3Fu) << 12) | ((Hw2 & 0x7FFu) << 1), 21);
              uint64_t Target = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
              B.FlushAll();
              Ref TBlk = GetOrCreateExitBlock(Target);
              Ref FBlk = GetOrCreateExitBlock(PC + 4);
              Emitter._CondJump(Emitter.Invalid(), Emitter.Invalid(), TBlk, FBlk, MapArmCond(Cond), Sz, true);
              Terminated = true; break;
            }
            if ((Hw2 & 0xD000u) == 0xD000u) { // BL.W
              uint32_t J1 = (Hw2 >> 13) & 1u, J2 = (Hw2 >> 11) & 1u;
              uint32_t I1 = ~(J1 ^ S) & 1u, I2 = ~(J2 ^ S) & 1u;
              int32_t Off = SignExtend32((S << 24) | (I1 << 23) | (I2 << 22) | ((Hw1 & 0x3FFu) << 12) | ((Hw2 & 0x7FFu) << 1), 25);
              uint64_t Target = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
              B.WriteGPR(14, B.Const32(static_cast<uint32_t>(PC + 4) | 1u), Sz);
              B.FlushAll();
              auto It = BlockMap.find(Target);
              if (It != BlockMap.end()) Emitter._Jump(It->second);
              else B.EmitExit(Target);
              Terminated = true; break;
            }
          } else if ((Hw1 & 0xFA00u) == 0xF000u && (Hw2 & 0x8000u) == 0u) { // T32 Data proc (mod imm)
            uint32_t Op = (Hw1 >> 5) & 0xFu;
            bool SBit = (Hw1 >> 4) & 1u;
            uint32_t Rn = Hw1 & 0xFu;
            uint32_t Rd = (Hw2 >> 8) & 0xFu;
            uint32_t Imm12 = (((Hw1 >> 10) & 1u) << 11) | (((Hw2 >> 12) & 7u) << 8) | (Hw2 & 0xFFu);
            uint32_t Imm = ThumbExpandImm(Imm12);
            uint32_t ArmOp = (Op == 0x8u) ? 0x4u : (Op == 0xDu) ? 0x2u : (Op == 0x2u) ? 0xCu : (Op == 0x0u) ? 0x0u : (Op == 0x4u) ? 0x1u : 0x4u;
            if (Op == 0xDu && Rd == 0xFu && SBit) ArmOp = 0xAu; // CMP
            if (Op == 0x2u && Rn == 0xFu) ArmOp = 0xDu; // MOV
            EmitArmALU(Emitter, B, ArmOp, SBit, Rd, B.ReadGPR(Rn, Sz), B.Const32(Imm));
          } else if ((Hw1 & 0xFB00u) == 0xF200u && (Hw2 & 0x8000u) == 0u) { // MOVW / MOVT
            bool IsMovt = (Hw1 >> 7) & 1u;
            uint32_t Rd = (Hw2 >> 8) & 0xFu;
            uint32_t Imm16 = ((Hw1 & 0xFu) << 12) | (((Hw1 >> 10) & 1u) << 11) | (((Hw2 >> 12) & 7u) << 8) | (Hw2 & 0xFFu);
            if (!IsMovt) B.WriteGPR(Rd, B.Const32(Imm16), Sz);
            else {
              Ref Low = Emitter._And(Sz, B.ReadGPR(Rd, Sz), B.Const32(0xFFFFu)).Node;
              B.WriteGPR(Rd, Emitter._Or(Sz, Low, B.Const32(Imm16 << 16)).Node, Sz);
            }
          } else if ((Hw1 & 0xFF80u) == 0xFB00u && ((Hw2 >> 4) & 0xFu) == 0u) { // MUL/MLA/MLS
            uint32_t Rn = Hw1 & 0xFu, Ra = (Hw2 >> 12) & 0xFu, Rd = (Hw2 >> 8) & 0xFu, Rm = Hw2 & 0xFu;
            Ref Prod = Emitter._Mul(Sz, B.ReadGPR(Rn, Sz), B.ReadGPR(Rm, Sz)).Node;
            if ((Hw2 & 0xF0u) == 0x10u) B.WriteGPR(Rd, Emitter._Sub(Sz, B.ReadGPR(Ra, Sz), Prod).Node, Sz);
            else if (Ra != 0xFu) B.WriteGPR(Rd, Emitter._Add(Sz, B.ReadGPR(Ra, Sz), Prod).Node, Sz);
            else B.WriteGPR(Rd, Prod, Sz);
          } else if ((Hw1 & 0xFFF0u) == 0xFB90u || (Hw1 & 0xFFF0u) == 0xFBB0u) { // SDIV/UDIV
            bool IsU = (Hw1 >> 5) & 1u;
            uint32_t Rn = Hw1 & 0xFu, Rd = (Hw2 >> 8) & 0xFu, Rm = Hw2 & 0xFu;
            Ref S1 = B.ReadGPR(Rn, Sz), S2 = B.ReadGPR(Rm, Sz);
            Ref Q = Emitter._AllocateGPR(true).Node;
            Ref R = Emitter._AllocateGPR(true).Node;
            if (IsU) Emitter._UDiv(Sz, S1, Emitter.Invalid(), S2, Q, R);
            else Emitter._Div(Sz, S1, Emitter.Invalid(), S2, Q, R);
            B.WriteGPR(Rd, Q, Sz);
          }
        }

        PC += Len;
      }

      if (!Terminated && BlockMap.count(PC)) {
        B.FlushAll();
        Emitter._Jump(BlockMap[PC]);
        Terminated = true;
      }
    }
  }

  for (const auto& [TargetPC, ExitBlk] : DeferredExitBlocks) {
    Emitter.SetCurrentCodeBlock(ExitBlk);
    IRBlockBuilder B(Emitter, OpSize::i32Bit);
    B.EmitExit(TargetPC);
  }

  return true;
}

} // namespace FEXCore::Frontend
