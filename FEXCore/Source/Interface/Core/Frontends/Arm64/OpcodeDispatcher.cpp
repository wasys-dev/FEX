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
#include <cstdio>
#include <map>
#include <vector>

namespace FEXCore::Frontend {

using namespace FEXCore::IR;
using namespace FEXCore::Frontend::Arm64;

static bool EmitArm64NonTermInsn(IREmitter& Emitter, IRBlockBuilder& B, uint32_t Insn, uint64_t PC) {
  const uint32_t Op0 = (Insn >> 25) & 0xFu;
  // LDR B/H/S/D and the narrow LD1/LDP forms clear the rest of Vt. Keep the
  // cached IR value 128 bits wide, even when the next instruction reads a
  // wider lane before the register cache is flushed.
  auto LoadVector = [&](OpSize Size, Ref Address, Ref Offset, MemOffsetType Mode, uint8_t Scale) -> Ref {
    if (Size == OpSize::i128Bit) {
      return Emitter._LoadMem(RegClass::FPR, Size, Address, Offset, Size, Mode, Scale).Node;
    }
    Ref Bits = Emitter._LoadMem(RegClass::GPR, Size, Address, Offset, Size, Mode, Scale).Node;
    Ref Zero = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
    return Emitter._VInsGPR(OpSize::i128Bit, Size, 0, Zero, Bits).Node;
  };
  auto RoundTiesAway = [&](Ref Input, OpSize Size) -> Ref {
    // Compare the fractional part instead of adding 0.5 to the original
    // value, which could round a number just below a tie up to an integer.
    constexpr OpSize Vec = OpSize::i128Bit;
    const bool Wide = Size == OpSize::i64Bit;
    Ref Zero = Emitter._VectorImm(Vec, OpSize::i8Bit, 0).Node;
    auto Scalar = [&](uint64_t Bits) { return Emitter._VInsGPR(Vec, Size, 0, Zero, B.Const(Size, Bits)).Node; };
    Ref Integral = Emitter._VFToIScalarInsert(Vec, Size, Zero, Input, IR::RoundMode::TowardsZero, true, true).Node;
    Ref Diff = Emitter._VFSubScalarInsert(Vec, Size, Input, Integral, true).Node;
    Ref Half = Scalar(Wide ? 0x3FE0000000000000ULL : 0x3F000000U);
    Ref Increment = Emitter._VFCMPLE(Vec, Size, Half, Emitter._VFAbs(Vec, Size, Diff).Node).Node;
    Ref One = Scalar(Wide ? 0x3FF0000000000000ULL : 0x3F800000U);
    Ref Sign = Emitter._VAnd(Vec, Input, Scalar(Wide ? 1ULL << 63 : 1U << 31)).Node;
    Ref Step = Emitter._VOr(Vec, Sign, Emitter._VAnd(Vec, Increment, One).Node).Node;
    return Emitter._VFAddScalarInsert(Vec, Size, Integral, Step, true).Node;
  };
  auto FloatToSigned = [&](Ref Input, OpSize InputSize, OpSize OutputSize) -> Ref {
    // The x86 conversion returns the minimum integer on overflow. Arm saturates
    // positive overflow to the maximum and maps either sign of NaN to zero.
    const bool Double = InputSize == OpSize::i64Bit;
    const bool Wide = OutputSize == OpSize::i64Bit;
    Ref Value = Emitter._Float_ToGPR_ZS(OutputSize, InputSize, Input, true).Node;
    Ref Bits = Emitter._VExtractToGPR(OpSize::i128Bit, InputSize, Input, 0).Node;
    const uint64_t Exponent = (Double ? 1023u : 127u) + (Wide ? 63u : 31u);
    Ref Limit = B.Const(InputSize, Exponent << (Double ? 52u : 23u));
    Ref Max = B.Const(OutputSize, Wide ? INT64_MAX : INT32_MAX);
    Value = Emitter._Select(OutputSize, InputSize, CondClass::SLT, Bits, Limit, Value, Max).Node;
    Ref Mag = Emitter._And(InputSize, Bits, B.Const(InputSize, Double ? INT64_MAX : INT32_MAX)).Node;
    Ref Infinity = B.Const(InputSize, Double ? 0x7FF0000000000000ULL : 0x7F800000ULL);
    return Emitter._Select(OutputSize, InputSize, CondClass::UGT, Mag, Infinity, B.Zero(OutputSize), Value).Node;
  };
  auto FloatToUnsigned = [&](Ref Input, OpSize InputSize, bool Is64) -> Ref {
    const bool IsDouble = InputSize == OpSize::i64Bit;
    // Both modes truncate positive inputs and saturate negative inputs to zero.
    // Align the implicit leading one to bit 63 to cover the entire uint64 range.
    constexpr OpSize Size = OpSize::i64Bit;
    const uint8_t Fraction = IsDouble ? 52 : 23;
    const uint64_t Bias = IsDouble ? 1023 : 127;
    Ref Raw = Emitter._VExtractToGPR(OpSize::i128Bit, InputSize, Input, 0).Node;
    if (!IsDouble) Raw = Emitter._Bfe(Size, 32, 0, Raw).Node;
    Ref Exp = Emitter._Bfe(Size, IsDouble ? 11 : 8, Fraction, Raw).Node;
    Ref Aligned = Emitter._Lshl(Size, Raw, B.Const64(63 - Fraction)).Node;
    Ref Mantissa = Emitter._Or(Size, Aligned, B.Const64(1ULL << 63)).Node;
    Ref Shift = Emitter._Sub(Size, B.Const64(Bias + 63), Exp).Node;
    Ref Value = Emitter._Lshr(Size, Mantissa, Shift).Node;
    Value = Emitter._Select(Size, Size, CondClass::ULT, Exp, B.Const64(Bias), B.Zero(Size), Value).Node;
    Value = Emitter._Select(Size, Size, CondClass::UGT, Exp, B.Const64(Bias + (Is64 ? 63 : 31)),
                            B.Const64(Is64 ? UINT64_MAX : UINT32_MAX), Value).Node;
    // All negative encodings and positive NaNs sort above positive infinity.
    Ref Infinity = B.Const64((2 * Bias + 1) << Fraction);
    Value = Emitter._Select(Size, Size, CondClass::UGT, Raw, Infinity, B.Zero(Size), Value).Node;
    return Value;
  };
  bool Handled = true;
  if ((Insn & 0xFFFFF01Fu) == 0xD503201Fu || // HINT (NOP, YIELD, WFE, WFI, SEV, SEVL, etc.)
          (Insn & 0xFFFFF0FFu) == 0xD503309Fu || // DSB
          (Insn & 0xFFFFF0FFu) == 0xD50330BFu || // DMB
          (Insn & 0xFFFFF0FFu) == 0xD50330DFu || // ISB
          (Insn & 0xFFFFF0FFu) == 0xD503305Fu) { // CLREX
        if ((Insn & 0xFFFFF01Fu) != 0xD503201Fu) {
          Emitter._Fence(FenceType::LoadStore);
        }
      } else if ((Insn & 0xFFF00000u) == 0xD5300000u) { // MRS
        uint32_t SysReg = (Insn >> 5) & 0x7FFFu;
        uint32_t Rt = Insn & 31u;
        if (SysReg == 0x5E82u) { // TPIDR_EL0
          Ref Tp = Emitter._LoadContextGPR(OpSize::i64Bit, CPUStateOffsets::TPIDR).Node;
          B.WriteGPR(Rt, Tp, OpSize::i64Bit, true);
        } else if (SysReg == 0x5807u) { // DCZID_EL0: 64-byte DC ZVA block (BS=4, DZP=0)
          B.WriteGPR(Rt, B.Const64(4ULL), OpSize::i64Bit, true);
        } else if (SysReg == 0x5F00u) { // CNTFRQ_EL0 (1 GHz virtual counter)
          B.WriteGPR(Rt, B.Const64(1000000000ULL), OpSize::i64Bit, true);
        } else if (SysReg == 0x5F02u) { // CNTVCT_EL0
          B.WriteGPR(Rt, Emitter._CycleCounter(false).Node, OpSize::i64Bit, true);
        } else {
          B.WriteGPR(Rt, B.Zero(OpSize::i64Bit), OpSize::i64Bit, true);
        }
      } else if ((Insn & 0xFFFFFFE0u) == 0xD50B7420u) { // DC ZVA, Xt (zero 64-byte cache line)
        B.FlushAll();
        uint32_t Rt = Insn & 31u;
        Ref Base = Emitter._And(OpSize::i64Bit, B.ReadGPR(Rt, OpSize::i64Bit, true), B.Const64(~63ULL)).Node;
        Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
        for (uint64_t Off = 0; Off < 64; Off += 16) {
          Ref OffNode = (Off == 0) ? Emitter.Invalid() : B.Const64(Off);
          Emitter._StoreMem(RegClass::FPR, OpSize::i128Bit, ZeroVec, Base, OffNode, OpSize::i128Bit, MemOffsetType::SXTX, 1);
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
          if (SetFlags && Rd == 31u) {
            Ref Src2 = B.Const(Sz, Imm);
            if (Sub) Emitter._SubNZCV(Sz, Src1, Src2);
            else Emitter._AddNZCV(Sz, Src1, Src2);
          } else if (SetFlags) {
            Ref Src2 = B.Const(Sz, Imm);
            Ref Res = Sub ? Emitter._SubWithFlags(Sz, Src1, Src2).Node
                          : Emitter._AddWithFlags(Sz, Src1, Src2).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          } else if (Imm == 0) {
            B.WriteGPR(Rd, Src1, Sz, false);
          } else {
            Ref Src2 = B.Const(Sz, Imm);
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
            if (Imms == WidthBits - 1u) { // LSR #imm / ASR #imm
              Ref Res = (Immr == 0u) ? Src
                      : (Opc == 2u)  ? Emitter._Lshr(Sz, Src, B.Const(Sz, Immr)).Node
                                     : Emitter._Ashr(Sz, Src, B.Const(Sz, Immr)).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            } else if (Imms >= Immr) {
              uint8_t Width = static_cast<uint8_t>(Imms - Immr + 1u);
              uint8_t Lsb = static_cast<uint8_t>(Immr);
              Ref Res = (Opc == 0u) ? Emitter._Sbfe(Sz, Width, Lsb, Src).Node
                                    : Emitter._Bfe(Sz, Width, Lsb, Src).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            } else if (Imms + 1u == Immr) { // LSL #(WidthBits - Immr)
              uint32_t Shift = WidthBits - Immr;
              Ref Res = Emitter._Lshl(Sz, Src, B.Const(Sz, Shift)).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            } else {
              // SBFIZ / UBFIZ (Imms + 1 < Immr)
              uint32_t Shift = WidthBits - Immr;
              Ref Masked = nullptr;
              if (Opc == 0u) {
                Masked = Emitter._Sbfe(Sz, static_cast<uint8_t>(Imms + 1u), 0, Src).Node;
              } else {
                uint64_t KeepMask = ((Imms + 1u) >= 64u) ? ~0ULL : ((1ULL << (Imms + 1u)) - 1ULL);
                Masked = Emitter._And(Sz, Src, B.Const(Sz, KeepMask)).Node;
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
        } else if (Op1 == 0x7u) { // EXTR / ROR (imm)
          bool Sf = (Insn >> 31) & 1u;
          uint32_t Rm = (Insn >> 16) & 31u;
          uint32_t Imms = (Insn >> 10) & 0x3Fu;
          uint32_t Rn = (Insn >> 5) & 31u;
          uint32_t Rd = Insn & 31u;
          OpSize Sz = Sf ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t WidthBits = Sf ? 64u : 32u;
          Ref Hi = B.ReadGPR(Rn, Sz, true);
          if (Rn == Rm && Imms < WidthBits) { // ROR #Imms
            Ref Res = (Imms == 0u) ? Hi : Emitter._Ror(Sz, Hi, B.Const(Sz, Imms)).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          } else {
            Ref Lo = B.ReadGPR(Rm, Sz, true);
            Ref Res = Emitter._Extr(Sz, Hi, Lo, static_cast<uint8_t>(Imms)).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          }
        } else {
          Handled = false;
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
          const uint32_t MaxShift = Sf ? 64u : 32u;
          if (Opc == 1u && !N && Imm6 == 0u && Rn == 31u) { // MOV Xd, Xm / MOV Wd, Wm
            B.WriteGPR(Rd, B.ReadGPR(Rm, Sz, true), Sz, true);
          } else if (Opc == 1u && N && Rn == 31u) { // MVN Xd, Xm (shifted)
            Ref S2 = B.ReadGPR(Rm, Sz, true);
            if (Imm6 != 0) {
              Ref ShAmt = B.Const(Sz, Imm6);
              S2 = (Shift == 0u) ? Emitter._Lshl(Sz, S2, ShAmt).Node
                 : (Shift == 1u) ? Emitter._Lshr(Sz, S2, ShAmt).Node
                 : (Shift == 2u) ? Emitter._Ashr(Sz, S2, ShAmt).Node
                                 : Emitter._Ror(Sz, S2, ShAmt).Node;
            }
            B.WriteGPR(Rd, Emitter._Not(Sz, S2).Node, Sz, true);
          } else if (Opc == 0u && N && Imm6 == 0u) { // BIC Xd, Xn, Xm
            B.WriteGPR(Rd, Emitter._Andn(Sz, B.ReadGPR(Rn, Sz, true), B.ReadGPR(Rm, Sz, true)).Node, Sz, true);
          } else if (Opc == 1u && !N && Rn != 31u && Imm6 != 0u && Imm6 < MaxShift && (Shift == 0u || Shift == 1u)) {
            Ref S1 = B.ReadGPR(Rn, Sz, true);
            Ref S2 = B.ReadGPR(Rm, Sz, true);
            Ref Res = (Shift == 0u) ? Emitter._Orlshl(Sz, S1, S2, static_cast<uint8_t>(Imm6)).Node
                                    : Emitter._Orlshr(Sz, S1, S2, static_cast<uint8_t>(Imm6)).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          } else {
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
          }
        } else if (Op1 == 0u && (Op2 & 0x9u) == 0x8u) { // Add/Sub (shifted register)
          bool Sub = (Insn >> 30) & 1u;
          bool SetFlags = (Insn >> 29) & 1u;
          uint32_t Shift = (Insn >> 22) & 3u;
          uint32_t Imm6 = (Insn >> 10) & 0x3Fu;
          const uint32_t MaxShift = Sf ? 64u : 32u;
          if (!SetFlags && Sub && Imm6 == 0u && Rn == 31u) { // NEG Xd, Xm
            B.WriteGPR(Rd, Emitter._Neg(Sz, B.ReadGPR(Rm, Sz, true)).Node, Sz, true);
          } else if (!SetFlags && !Sub && Rm == 31u) { // ADD Xd, Xn, XZR
            B.WriteGPR(Rd, B.ReadGPR(Rn, Sz, true), Sz, true);
          } else if (!SetFlags && !Sub && Imm6 == 0u && Rn == 31u) { // ADD Xd, XZR, Xm
            B.WriteGPR(Rd, B.ReadGPR(Rm, Sz, true), Sz, true);
          } else if (!SetFlags && Imm6 != 0u && Imm6 < MaxShift && Shift <= 2u) {
            Ref S1 = B.ReadGPR(Rn, Sz, true);
            Ref S2 = B.ReadGPR(Rm, Sz, true);
            ShiftType ShType = (Shift == 0u) ? ShiftType::LSL
                             : (Shift == 1u) ? ShiftType::LSR
                                             : ShiftType::ASR;
            Ref Res = Sub ? Emitter._SubShift(Sz, S1, S2, ShType, static_cast<uint8_t>(Imm6)).Node
                          : Emitter._AddShift(Sz, S1, S2, ShType, static_cast<uint8_t>(Imm6)).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          } else {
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
          if (!S && ((Insn >> 30) & 1u) == 1u) { // 1-source: RBIT/REV16/REV32/REV/CLZ
            Ref S1 = B.ReadGPR(Rn, Sz, true);
            Ref Res = nullptr;
            if (Opc == 0u) Res = Emitter._Rbit(Sz, S1).Node;
            else if (Opc == 1u) { // REV16
              Ref Lo = Emitter._And(Sz, Emitter._Lshr(Sz, S1, B.Const(Sz, 8)).Node,
                                    B.Const(Sz, Sf ? 0x00FF00FF00FF00FFULL : 0x00FF00FFULL)).Node;
              Ref Hi = Emitter._And(Sz, Emitter._Lshl(Sz, S1, B.Const(Sz, 8)).Node,
                                    B.Const(Sz, Sf ? 0xFF00FF00FF00FF00ULL : 0xFF00FF00ULL)).Node;
              Res = Emitter._Or(Sz, Lo, Hi).Node;
            } else if (Opc == 2u) { // REV (32-bit) / REV32 (64-bit)
              if (!Sf) {
                Res = Emitter._Rev(OpSize::i32Bit, S1).Node;
              } else {
                Ref Lo = Emitter._Rev(OpSize::i32Bit, Emitter._Bfe(OpSize::i32Bit, 32, 0, S1).Node).Node;
                Ref Hi = Emitter._Rev(OpSize::i32Bit, Emitter._Bfe(OpSize::i64Bit, 32, 32, S1).Node).Node;
                Res = Emitter._Or(OpSize::i64Bit, Emitter._Bfe(OpSize::i64Bit, 32, 0, Lo).Node,
                                  Emitter._Lshl(OpSize::i64Bit, Emitter._Bfe(OpSize::i64Bit, 32, 0, Hi).Node, B.Const64(32)).Node).Node;
              }
            } else if (Opc == 3u && Sf) {
              Res = Emitter._Rev(OpSize::i64Bit, S1).Node;
            } else if (Opc == 4u) { // CLZ (0 -> Bits)
              Res = Emitter._CountLeadingZeroes(Sz, S1).Node;
            } else if (Opc == 5u) { // CLS (Count Leading Sign bits)
              uint32_t Bits = Sf ? 64u : 32u;
              Ref SignMask = Emitter._Ashr(Sz, S1, B.Const(Sz, Bits - 1u)).Node;
              Ref Xored = Emitter._Xor(Sz, S1, SignMask).Node;
              Res = Emitter._Sub(Sz, Emitter._CountLeadingZeroes(Sz, Xored).Node, B.Const(Sz, 1u)).Node;
            } else {
              Handled = false;
            }
            if (Res) B.WriteGPR(Rd, Res, Sz, true);
          } else { // 2-source: UDIV/SDIV/LSLV/LSRV/ASRV/RORV
            Ref S1 = B.ReadGPR(Rn, Sz, true);
            Ref S2 = B.ReadGPR(Rm, Sz, true);
            Ref Res = nullptr;
            switch (Opc) {
            case 2u: { // UDIV (ARM64: div-by-zero returns 0)
              Ref SafeDiv = Emitter._Select(Sz, Sz, CondClass::EQ, S2, B.Zero(Sz), B.Const(Sz, 1), S2).Node;
              Ref Quotient = Emitter._AllocateGPR(true).Node;
              Ref Remainder = Emitter._AllocateGPR(true).Node;
              Emitter._UDiv(Sz, S1, Emitter.Invalid(), SafeDiv, Quotient, Remainder);
              Res = Emitter._Select(Sz, Sz, CondClass::EQ, S2, B.Zero(Sz), B.Zero(Sz), Quotient).Node;
              break;
            }
            case 3u: { // SDIV (ARM64: div-by-zero returns 0)
              Ref SafeDiv = Emitter._Select(Sz, Sz, CondClass::EQ, S2, B.Zero(Sz), B.Const(Sz, 1), S2).Node;
              Ref Quotient = Emitter._AllocateGPR(true).Node;
              Ref Remainder = Emitter._AllocateGPR(true).Node;
              Emitter._Div(Sz, S1, Emitter.Invalid(), SafeDiv, Quotient, Remainder);
              Res = Emitter._Select(Sz, Sz, CondClass::EQ, S2, B.Zero(Sz), B.Zero(Sz), Quotient).Node;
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
        } else if (Op1 == 1u && Op2 == 0x0u && ((Insn >> 10) & 0x3Fu) == 0u) { // ADC / ADCS / SBC / SBCS
          bool Sub = (Insn >> 30) & 1u;
          bool SetFlags = (Insn >> 29) & 1u;
          Ref S1 = B.ReadGPR(Rn, Sz, true);
          Ref S2 = B.ReadGPR(Rm, Sz, true);
          if (SetFlags && Rd == 31u) {
            if (Sub) Emitter._SbbNZCV(Sz, S1, S2);
            else Emitter._AdcNZCV(Sz, S1, S2);
          } else if (SetFlags) {
            Ref Res = Sub ? Emitter._SbbWithFlags(Sz, S1, S2).Node
                          : Emitter._AdcWithFlags(Sz, S1, S2).Node;
            B.WriteGPR(Rd, Res, Sz, true);
          } else {
            Ref Res = Sub ? Emitter._Sbb(Sz, S1, S2).Node
                          : Emitter._Adc(Sz, S1, S2).Node;
            B.WriteGPR(Rd, Res, Sz, true);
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
            if (Rn == 31u && Rm == 31u && Cond < 14u) { // CSET Rd, inv(Cond)
              B.WriteGPR(Rd, Emitter._NZCVSelect(Sz, MapA64Cond(Cond ^ 1u), B.Const(Sz, 1), B.Const(Sz, 0)).Node, Sz, true);
            } else {
              B.WriteGPR(Rd, Emitter._NZCVSelectIncrement(Sz, MapA64Cond(Cond), TVal, FVal).Node, Sz, true);
            }
          } else if (Opc && Op2Low == 0u && Rn == 31u && Rm == 31u && Cond < 14u) { // CSETM Rd, inv(Cond)
            B.WriteGPR(Rd, Emitter._NZCVSelect(Sz, MapA64Cond(Cond ^ 1u), B.Const(Sz, ~0ULL), B.Zero(Sz)).Node, Sz, true);
          } else {
            Ref AltF = (!Opc || Op2Low == 0u) ? Emitter._Not(Sz, FVal).Node : Emitter._Neg(Sz, FVal).Node;
            B.WriteGPR(Rd, Emitter._NZCVSelect(Sz, MapA64Cond(Cond), TVal, AltF).Node, Sz, true);
          }
        } else if (Op1 == 1u && Op2 == 0x2u) { // CCMP / CCMN
          bool IsCcmp = (Insn >> 30) & 1u;
          bool IsImm = (Insn >> 11) & 1u;
          uint32_t Cond = (Insn >> 12) & 0xFu;
          uint32_t Nzcv = Insn & 0xFu;
          Ref S1 = B.ReadGPR(Rn, Sz, true);
          Ref S2 = IsImm ? B.Const(Sz, Rm) : B.ReadGPR(Rm, Sz, true);
          if (IsCcmp) Emitter._CondSubNZCV(Sz, S1, S2, MapA64Cond(Cond), static_cast<uint8_t>(Nzcv));
          else Emitter._CondAddNZCV(Sz, S1, S2, MapA64Cond(Cond), static_cast<uint8_t>(Nzcv));
        } else if (Op1 == 1u && (Op2 & 0x8u) == 0x8u) { // 3-source: MADD/MSUB/SMADDL/UMADDL/SMULH/UMULH
          uint32_t Op31 = (Insn >> 21) & 7u;
          bool O0 = (Insn >> 15) & 1u;
          uint32_t Ra = (Insn >> 10) & 31u;
          if (Op31 == 0u) { // MADD / MSUB / MUL / MNEG
            Ref Prod = Emitter._Mul(Sz, B.ReadGPR(Rn, Sz, true), B.ReadGPR(Rm, Sz, true)).Node;
            if (Ra == 31u) {
              Ref Res = O0 ? Emitter._Neg(Sz, Prod).Node : Prod;
              B.WriteGPR(Rd, Res, Sz, true);
            } else {
              Ref Acc = B.ReadGPR(Ra, Sz, true);
              Ref Res = O0 ? Emitter._Sub(Sz, Acc, Prod).Node : Emitter._Add(Sz, Acc, Prod).Node;
              B.WriteGPR(Rd, Res, Sz, true);
            }
          } else if (Op31 == 1u || Op31 == 5u) { // SMADDL / UMADDL / SMULL / UMULL / SMNEGL / UMNEGL
            Ref S1 = B.ReadGPR(Rn, OpSize::i32Bit, true);
            Ref S2 = B.ReadGPR(Rm, OpSize::i32Bit, true);
            Ref W1 = (Op31 == 1u) ? Emitter._Sbfe(OpSize::i64Bit, 32, 0, S1).Node
                                  : Emitter._Bfe(OpSize::i64Bit, 32, 0, S1).Node;
            Ref W2 = (Op31 == 1u) ? Emitter._Sbfe(OpSize::i64Bit, 32, 0, S2).Node
                                  : Emitter._Bfe(OpSize::i64Bit, 32, 0, S2).Node;
            Ref Prod = Emitter._Mul(OpSize::i64Bit, W1, W2).Node;
            if (Ra == 31u) {
              Ref Res = O0 ? Emitter._Neg(OpSize::i64Bit, Prod).Node : Prod;
              B.WriteGPR(Rd, Res, OpSize::i64Bit, true);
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
          } else {
            Handled = false;
          }
        } else {
          Handled = false;
        }
      }

      // ---------------------------------------------------------------
      // 4. Loads & Stores (Scalar + Pair + SIMD Q/D/S + Atomics)
      // ---------------------------------------------------------------
      else if ((Op0 & 0x5u) == 0x4u) {
        // A protection fault may retry this instruction after invalidating translated code.
        B.FlushAll();
        uint32_t SizeBits = (Insn >> 30) & 3u;
        bool V = (Insn >> 26) & 1u;
        uint32_t Opc = (Insn >> 22) & 3u;
        uint32_t Rn = (Insn >> 5) & 31u;
        uint32_t Rt = Insn & 31u;

        // Even byte and halfword stores and atomics read W registers. Keep WZR
        // constants at register width and narrow only the memory access.
        const OpSize DataRegSize = SizeBits == 3u ? OpSize::i64Bit : OpSize::i32Bit;

        // Load/Store Pair (STP/LDP/LDNP/STNP)
        if (((Insn >> 27) & 7u) == 5u && !V) {
          bool IsLoad = (Insn >> 22) & 1u;
          uint32_t Type = (Insn >> 23) & 3u; // 0=non-temporal signed offset, 1=post, 2=signed offset, 3=pre
          uint32_t Rt2 = (Insn >> 10) & 31u;
          int64_t Imm7 = SignExtend((Insn >> 15) & 0x7Fu, 7);
          OpSize MemSz = (SizeBits == 2u) ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Scale = (SizeBits == 2u) ? 8u : 4u;
          int64_t ByteOff = Imm7 * static_cast<int64_t>(Scale);
          Ref Base = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Addr = Base;
          Ref Off1 = Emitter.Invalid();
          Ref Off2 = B.Const64(Scale);
          if (Type == 0u || Type == 2u) {
            Off1 = (ByteOff == 0) ? Emitter.Invalid() : B.Const64(static_cast<uint64_t>(ByteOff));
            int64_t ByteOff2 = ByteOff + static_cast<int64_t>(Scale);
            Off2 = (ByteOff2 == 0) ? Emitter.Invalid() : B.Const64(static_cast<uint64_t>(ByteOff2));
          } else if (Type == 3u && ByteOff != 0) {
            Addr = Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(ByteOff))).Node;
          }
          if (IsLoad) {
            Ref V1 = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, Off1, MemSz, MemOffsetType::SXTX, 1).Node;
            Ref V2 = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, Off2, MemSz, MemOffsetType::SXTX, 1).Node;
            if (SizeBits == 1u) { // LDPSW
              V1 = Emitter._Sbfe(OpSize::i64Bit, 32, 0, V1).Node;
              V2 = Emitter._Sbfe(OpSize::i64Bit, 32, 0, V2).Node;
            }
            B.WriteGPR(Rt, V1, SizeBits == 0u ? OpSize::i32Bit : OpSize::i64Bit, true);
            B.WriteGPR(Rt2, V2, SizeBits == 0u ? OpSize::i32Bit : OpSize::i64Bit, true);
          } else {
            Ref V1 = B.ReadGPR(Rt, MemSz, true);
            Ref V2 = B.ReadGPR(Rt2, MemSz, true);
            Emitter._StoreMem(RegClass::GPR, MemSz, V1, Addr, Off1, MemSz, MemOffsetType::SXTX, 1);
            Emitter._StoreMem(RegClass::GPR, MemSz, V2, Addr, Off2, MemSz, MemOffsetType::SXTX, 1);
          }
          if (Type == 1u && ByteOff != 0) {
            B.WriteGPR(Rn, Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(ByteOff))).Node, OpSize::i64Bit, false);
          } else if (Type == 3u && ByteOff != 0) {
            B.WriteGPR(Rn, Addr, OpSize::i64Bit, false);
          }
        }
        // SIMD/FP Load/Store Pair (STP/LDP/LDNP/STNP Q/D/S)
        else if (((Insn >> 27) & 7u) == 5u && V) {
          bool IsLoad = (Insn >> 22) & 1u;
          uint32_t Type = (Insn >> 23) & 3u;
          uint32_t Rt2 = (Insn >> 10) & 31u;
          int64_t Imm7 = SignExtend((Insn >> 15) & 0x7Fu, 7);
          OpSize MemSz = (SizeBits == 2u) ? OpSize::i128Bit
                       : (SizeBits == 1u) ? OpSize::i64Bit
                                          : OpSize::i32Bit;
          uint32_t Scale = (SizeBits == 2u) ? 16u : (SizeBits == 1u) ? 8u : 4u;
          int64_t ByteOff = Imm7 * static_cast<int64_t>(Scale);
          Ref Base = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Addr = Base;
          Ref Off1 = Emitter.Invalid();
          Ref Off2 = B.Const64(Scale);
          if (Type == 0u || Type == 2u) {
            Off1 = (ByteOff == 0) ? Emitter.Invalid() : B.Const64(static_cast<uint64_t>(ByteOff));
            int64_t ByteOff2 = ByteOff + static_cast<int64_t>(Scale);
            Off2 = (ByteOff2 == 0) ? Emitter.Invalid() : B.Const64(static_cast<uint64_t>(ByteOff2));
          } else if (Type == 3u && ByteOff != 0) {
            Addr = Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(ByteOff))).Node;
          }
          if (IsLoad) {
            Ref V1 = LoadVector(MemSz, Addr, Off1, MemOffsetType::SXTX, 1);
            Ref V2 = LoadVector(MemSz, Addr, Off2, MemOffsetType::SXTX, 1);
            B.WriteVec(Rt, V1);
            B.WriteVec(Rt2, V2);
          } else {
            Emitter._StoreMem(RegClass::FPR, MemSz, B.ReadVec(Rt), Addr, Off1, MemSz, MemOffsetType::SXTX, 1);
            Emitter._StoreMem(RegClass::FPR, MemSz, B.ReadVec(Rt2), Addr, Off2, MemSz, MemOffsetType::SXTX, 1);
          }
          if (Type == 1u && ByteOff != 0) {
            B.WriteGPR(Rn, Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(ByteOff))).Node, OpSize::i64Bit, false);
          } else if (Type == 3u && ByteOff != 0) {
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
        else if (((Insn >> 27) & 7u) == 7u && !V &&
                 (((Insn >> 24) & 1u) != 0u || ((Insn >> 21) & 1u) == 0u || ((Insn >> 10) & 3u) == 2u)) {
          if (SizeBits == 3u && Opc == 2u) {
            // PRFM (prefetch): architectural hint, no-op.
          } else {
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
            Ref MemOffset = Emitter.Invalid();
            MemOffsetType MemOffType = MemOffsetType::SXTX;
            uint8_t MemOffScale = 1u;
            bool Writeback = false;
            Ref NewBase = nullptr;

            if (IsUnsignedImm) {
              uint64_t Off = ((Insn >> 10) & 0xFFFu) * Scale;
              if (Off != 0) MemOffset = B.Const64(Off);
            } else if (((Insn >> 21) & 1u) == 1u && ((Insn >> 10) & 3u) == 2u) { // reg offset
              uint32_t Rm = (Insn >> 16) & 31u;
              uint32_t Option = (Insn >> 13) & 7u;
              bool S = (Insn >> 12) & 1u;
              if (Rm != 31u) {
                MemOffset = B.ReadGPR(Rm, OpSize::i64Bit, true);
                if (Option == 2u) MemOffType = MemOffsetType::UXTW;
                else if (Option == 6u) MemOffType = MemOffsetType::SXTW;
                if (S && Scale > 1u) MemOffScale = static_cast<uint8_t>(Scale);
              }
            } else {
              uint32_t Mode = (Insn >> 10) & 3u;
              int64_t Imm9 = SignExtend((Insn >> 12) & 0x1FFu, 9);
              if (Mode == 0u || Mode == 2u) {
                if (Imm9 != 0) MemOffset = B.Const64(static_cast<uint64_t>(Imm9));
              } else if (Mode == 1u) {
                if (Imm9 != 0) {
                  NewBase = Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(Imm9))).Node;
                  Writeback = true;
                }
              } else { // Mode == 3u
                if (Imm9 != 0) {
                  NewBase = Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(Imm9))).Node;
                  Addr = NewBase;
                  Writeback = true;
                }
              }
            }

            if (IsLoad) {
              Ref Val = Emitter._LoadMem(RegClass::GPR, MemSz, Addr, MemOffset, MemSz, MemOffType, MemOffScale).Node;
              OpSize DstSz = (SizeBits == 3u || SignExt64) ? OpSize::i64Bit : OpSize::i32Bit;
              if (SignExt64 || SignExt32) {
                uint8_t W = static_cast<uint8_t>(Scale * 8u);
                Val = Emitter._Sbfe(DstSz, W, 0, Val).Node;
              }
              B.WriteGPR(Rt, Val, DstSz, true);
            } else {
              Emitter._StoreMem(RegClass::GPR, MemSz, B.ReadGPR(Rt, DataRegSize, true), Addr, MemOffset, MemSz, MemOffType, MemOffScale);
            }
            if (Writeback && NewBase) {
              B.WriteGPR(Rn, NewBase, OpSize::i64Bit, false);
            }
          }
        }
        // SIMD/FP Load/Store (Q/D/S/H/B)
        else if (((Insn >> 27) & 7u) == 7u && V) {
          bool IsQ = ((Opc & 2u) != 0u) && SizeBits == 0u;
          OpSize MemSz = IsQ ? OpSize::i128Bit
                       : (SizeBits == 3u) ? OpSize::i64Bit
                       : (SizeBits == 2u) ? OpSize::i32Bit
                       : (SizeBits == 1u) ? OpSize::i16Bit
                                          : OpSize::i8Bit;
          uint32_t Scale = IsQ ? 16u : (1u << SizeBits);
          bool IsLoad = (Opc & 1u) != 0u;
          Ref Base = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Addr = Base;
          Ref MemOffset = Emitter.Invalid();
          MemOffsetType MemOffType = MemOffsetType::SXTX;
          uint8_t MemOffScale = 1u;
          bool Writeback = false;
          Ref NewBase = nullptr;
          if ((Insn >> 24) & 1u) {
            uint64_t Off = ((Insn >> 10) & 0xFFFu) * Scale;
            if (Off != 0) MemOffset = B.Const64(Off);
          } else if (((Insn >> 21) & 1u) == 1u && ((Insn >> 10) & 3u) == 2u) { // reg offset
            uint32_t Rm = (Insn >> 16) & 31u;
            uint32_t Option = (Insn >> 13) & 7u;
            bool S = (Insn >> 12) & 1u;
            if (Rm != 31u) {
              MemOffset = B.ReadGPR(Rm, OpSize::i64Bit, true);
              if (Option == 2u) MemOffType = MemOffsetType::UXTW;
              else if (Option == 6u) MemOffType = MemOffsetType::SXTW;
              if (S && Scale > 1u) MemOffScale = static_cast<uint8_t>(Scale);
            }
          } else {
            uint32_t Mode = (Insn >> 10) & 3u;
            int64_t Imm9 = SignExtend((Insn >> 12) & 0x1FFu, 9);
            if (Mode == 0u || Mode == 2u) {
              if (Imm9 != 0) MemOffset = B.Const64(static_cast<uint64_t>(Imm9));
            } else if (Mode == 1u) {
              if (Imm9 != 0) {
                NewBase = Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(Imm9))).Node;
                Writeback = true;
              }
            } else { // Mode == 3u
              if (Imm9 != 0) {
                NewBase = Emitter._Add(OpSize::i64Bit, Base, B.Const64(static_cast<uint64_t>(Imm9))).Node;
                Addr = NewBase;
                Writeback = true;
              }
            }
          }
          if (IsLoad) {
            Ref VVal = LoadVector(MemSz, Addr, MemOffset, MemOffType, MemOffScale);
            B.WriteVec(Rt, VVal);
          } else {
            Emitter._StoreMem(RegClass::FPR, MemSz, B.ReadVec(Rt), Addr, MemOffset, MemSz, MemOffType, MemOffScale);
          }
          if (Writeback && NewBase) {
            B.WriteGPR(Rn, NewBase, OpSize::i64Bit, false);
          }
        }
        // Atomics: LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP
        else if (((Insn >> 24) & 0x3Fu) == 0x38u && ((Insn >> 21) & 1u) == 1u) {
          OpSize MemSz = (SizeBits == 3u) ? OpSize::i64Bit
                       : (SizeBits == 2u) ? OpSize::i32Bit
                       : (SizeBits == 1u) ? OpSize::i16Bit
                                          : OpSize::i8Bit;
          uint32_t Rs = (Insn >> 16) & 31u;
          uint32_t OpcA = (Insn >> 12) & 0xFu;
          Ref Addr = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Val = B.ReadGPR(Rs, DataRegSize, true);
          Ref Old = nullptr;
          if (((Insn >> 10) & 3u) == 0u) {
            if (OpcA == 0u) Old = Emitter._AtomicFetchAdd(MemSz, Val, Addr).Node;
            else if (OpcA == 1u) Old = Emitter._AtomicFetchAnd(MemSz, Emitter._Not(DataRegSize, Val).Node, Addr).Node;
            else if (OpcA == 2u) Old = Emitter._AtomicFetchXor(MemSz, Val, Addr).Node;
            else if (OpcA == 3u) Old = Emitter._AtomicFetchOr(MemSz, Val, Addr).Node;
            else if (OpcA >= 4u && OpcA <= 7u) {
              CondClass CC = (OpcA == 4u) ? CondClass::SGT
                           : (OpcA == 5u) ? CondClass::SLT
                           : (OpcA == 6u) ? CondClass::UGT
                                          : CondClass::ULT;
              Ref Cur = Emitter._LoadMemTSO(RegClass::GPR, MemSz, Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1).Node;
              OpSize CmpSz = (MemSz == OpSize::i64Bit) ? OpSize::i64Bit : OpSize::i32Bit;
              Ref CmpCur = Cur;
              Ref CmpVal = Val;
              if (MemSz == OpSize::i8Bit || MemSz == OpSize::i16Bit) {
                const uint8_t Bits = (MemSz == OpSize::i8Bit) ? 8u : 16u;
                if (OpcA == 4u || OpcA == 5u) {
                  CmpCur = Emitter._Sbfe(OpSize::i32Bit, Bits, 0, Cur).Node;
                  CmpVal = Emitter._Sbfe(OpSize::i32Bit, Bits, 0, Val).Node;
                } else {
                  CmpCur = Emitter._Bfe(OpSize::i32Bit, Bits, 0, Cur).Node;
                  CmpVal = Emitter._Bfe(OpSize::i32Bit, Bits, 0, Val).Node;
                }
              }
              Ref Des = Emitter._Select(CmpSz, CmpSz, CC, CmpCur, CmpVal, CmpCur, CmpVal).Node;
              Old = Emitter._CAS(MemSz, Cur, Des, Addr).Node;
            }
            else if (OpcA == 8u) Old = Emitter._AtomicSwap(MemSz, Val, Addr).Node;
            else Handled = false;
          } else {
            Handled = false;
          }
          if (Old) B.WriteGPR(Rt, Old, DataRegSize, true);
        } else if (((Insn >> 24) & 0x3Fu) == 0x08u && ((Insn >> 21) & 1u) == 1u) { // CAS / CASB / CASH
          OpSize MemSz = (SizeBits == 3u) ? OpSize::i64Bit
                       : (SizeBits == 2u) ? OpSize::i32Bit
                       : (SizeBits == 1u) ? OpSize::i16Bit
                                          : OpSize::i8Bit;
          uint32_t Rs = (Insn >> 16) & 31u;
          Ref Addr = B.ReadGPR(Rn, OpSize::i64Bit, false);
          Ref Exp = B.ReadGPR(Rs, DataRegSize, true);
          Ref Des = B.ReadGPR(Rt, DataRegSize, true);
          Ref Old = Emitter._CAS(MemSz, Exp, Des, Addr).Node;
          B.WriteGPR(Rs, Old, DataRegSize, true);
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
            B.WriteGPR(Rt, Val, DataRegSize, true);
          } else {
            Emitter._Fence(FenceType::LoadStore);
            Emitter._StoreMem(RegClass::GPR, MemSz, B.ReadGPR(Rt, DataRegSize, true), Addr, Emitter.Invalid(), MemSz, MemOffsetType::SXTX, 1);
            Emitter._Fence(FenceType::LoadStore);
            B.WriteGPR(Rs, B.Zero(OpSize::i32Bit), OpSize::i32Bit, true);
          }
        }
        // SIMD/FP LDR (literal) S/D/Q
        else if (((Insn >> 24) & 0x3Fu) == 0x1Cu && SizeBits < 3u) {
          int64_t Imm19 = SignExtend((Insn >> 5) & 0x7FFFFu, 19) * 4;
          uint64_t Target = PC + static_cast<uint64_t>(Imm19);
          OpSize MemSz = (SizeBits == 2u) ? OpSize::i128Bit : (SizeBits == 1u) ? OpSize::i64Bit : OpSize::i32Bit;
          Ref Val = LoadVector(MemSz, B.Const64(Target), Emitter.Invalid(), MemOffsetType::SXTX, 1);
          B.WriteVec(Rt, Val);
        }
        // AdvSIMD LD1-4/ST1-4 (multiple structures, no-offset & post-index)
        else if ((Insn & 0xBFBF0000u) == 0x0C000000u || (Insn & 0xBFA00000u) == 0x0C800000u) {
          bool Q = (Insn >> 30) & 1u;
          bool IsLoad = (Insn >> 22) & 1u;
          bool PostIndex = (Insn & 0x00800000u) != 0u;
          uint32_t Opcode = (Insn >> 12) & 0xFu;
          const uint32_t Fields = Opcode == 0x8u ? 2u : Opcode == 0x4u ? 3u : Opcode == 0x0u ? 4u : 1u;
          const uint32_t Size = (Insn >> 10) & 3u;
          uint32_t NumRegs = Fields > 1 ? Fields
                           : (Opcode == 0x7u) ? 1u
                           : (Opcode == 0xAu) ? 2u
                           : (Opcode == 0x6u) ? 3u
                           : (Opcode == 0x2u) ? 4u : 0u;
          if (NumRegs == 0u || (Fields > 1 && !Q && Size == 3)) {
            Handled = false;
          } else {
            OpSize MemSz = Q ? OpSize::i128Bit : OpSize::i64Bit;
            uint64_t Step = Q ? 16ULL : 8ULL;
            Ref Addr = B.ReadGPR(Rn, OpSize::i64Bit, false);
            // Read all sources before writing any destination, including register lists wrapping at V31.
            std::array<Ref, 4> Input {};
            for (uint32_t I = 0; I < NumRegs; ++I) {
              if (IsLoad) {
                Ref Offset = I ? B.Const64(I * Step) : Emitter.Invalid();
                Input[I] = LoadVector(MemSz, Addr, Offset, MemOffsetType::SXTX, 1);
              } else {
                Input[I] = B.ReadVec((Rt + I) & 31u);
              }
            }
            for (uint32_t I = 0; I < NumRegs; ++I) {
              Ref Value = Input[I];
              if (Fields > 1) {
                const OpSize LaneSize = static_cast<OpSize>(1u << Size);
                const uint32_t Lanes = Step >> Size;
                Value = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
                for (uint32_t Lane = 0; Lane < Lanes; ++Lane) {
                  // Memory is an array of records. Each register represents one field.
                  const uint32_t Flat = IsLoad ? Lane * Fields + I : I * Lanes + Lane;
                  const uint32_t Src = IsLoad ? Flat / Lanes : Flat % Fields;
                  const uint32_t SrcLane = IsLoad ? Flat % Lanes : Flat / Fields;
                  Value = Emitter._VInsElement(OpSize::i128Bit, LaneSize, Lane, SrcLane, Value, Input[Src]).Node;
                }
              }
              if (IsLoad) {
                B.WriteVec((Rt + I) & 31u, Value);
              } else {
                Ref Offset = I ? B.Const64(I * Step) : Emitter.Invalid();
                Emitter._StoreMem(RegClass::FPR, MemSz, Value, Addr, Offset, MemSz, MemOffsetType::SXTX, 1);
              }
            }
            if (PostIndex) {
              uint32_t Rm = (Insn >> 16) & 31u;
              Ref Inc = (Rm == 31u) ? B.Const64(NumRegs * Step) : B.ReadGPR(Rm, OpSize::i64Bit, true);
              B.WriteGPR(Rn, Emitter._Add(OpSize::i64Bit, Addr, Inc).Node, OpSize::i64Bit, false);
            }
          }
        }
        // AdvSIMD LD1/ST1 of one lane. Q is the high index bit here, not the vector width.
        else if ((Insn & 0xBF202000u) == 0x0D000000u && ((Insn >> 14) & 3u) != 3u) {
          const bool PostIndex = (Insn & 0x00800000u) != 0;
          const uint32_t Rm = (Insn >> 16) & 31u;
          const uint32_t Scale = (Insn >> 14) & 3u;
          const uint32_t QsSize = (((Insn >> 30) & 1u) << 3) | ((Insn >> 10) & 7u);
          const uint32_t Shift = Scale == 2u && (QsSize & 1u) ? 3u : Scale;
          if ((!PostIndex && Rm != 0u) || (Scale == 1u && (QsSize & 1u)) ||
              (Scale == 2u && (QsSize & 2u)) || (Shift == 3u && (QsSize & 4u))) {
            Handled = false;
          } else {
            constexpr OpSize Sizes[] {OpSize::i8Bit, OpSize::i16Bit, OpSize::i32Bit, OpSize::i64Bit};
            const OpSize ESz = Sizes[Shift];
            const uint8_t Index = static_cast<uint8_t>(QsSize >> Shift);
            Ref Addr = B.ReadGPR(Rn, OpSize::i64Bit, false);
            Ref Old = B.ReadVec(Rt);
            if (Insn & 0x00400000u) {
              Ref Value = Emitter._LoadMem(RegClass::GPR, ESz, Addr, Emitter.Invalid(), ESz, MemOffsetType::SXTX, 1).Node;
              B.WriteVec(Rt, Emitter._VInsGPR(OpSize::i128Bit, ESz, Index, Old, Value).Node);
            } else {
              Ref Value = Emitter._VExtractToGPR(OpSize::i128Bit, ESz, Old, Index).Node;
              Emitter._StoreMem(RegClass::GPR, ESz, Value, Addr, Emitter.Invalid(), ESz, MemOffsetType::SXTX, 1);
            }
            if (PostIndex) {
              Ref Inc = Rm == 31u ? B.Const64(1ULL << Shift) : B.ReadGPR(Rm, OpSize::i64Bit, true);
              B.WriteGPR(Rn, Emitter._Add(OpSize::i64Bit, Addr, Inc).Node, OpSize::i64Bit, false);
            }
          }
        }
        // AdvSIMD LD1R through LD4R, optionally with immediate or register post-index.
        else if ((Insn & 0xBFDFD000u) == 0x0D40C000u || (Insn & 0xBFC0D000u) == 0x0DC0C000u) {
          const bool Q = (Insn >> 30) & 1u;
          const uint32_t Shift = (Insn >> 10) & 3u;
          const OpSize ElemSz = static_cast<OpSize>(1u << Shift);
          const uint32_t Count = 1 + ((Insn >> 21) & 1u) + ((Insn >> 12) & 2u);
          Ref Addr = B.ReadGPR(Rn, OpSize::i64Bit, false);
          for (uint32_t I = 0; I < Count; ++I) {
            Ref Offset = I ? B.Const64(I << Shift) : Emitter.Invalid();
            Ref Scalar = Emitter._LoadMem(RegClass::GPR, ElemSz, Addr, Offset, ElemSz, MemOffsetType::SXTX, 1).Node;
            Ref Vec = Emitter._VDupFromGPR(OpSize::i128Bit, ElemSz, Scalar).Node;
            if (!Q) Vec = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, Vec, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec((Rt + I) & 31u, Vec);
          }
          if (Insn & (1u << 23)) {
            const uint32_t Rm = (Insn >> 16) & 31u;
            Ref Inc = Rm == 31u ? B.Const64(Count << Shift) : B.ReadGPR(Rm, OpSize::i64Bit, true);
            B.WriteGPR(Rn, Emitter._Add(OpSize::i64Bit, Addr, Inc).Node, OpSize::i64Bit, false);
          }
        } else {
          Handled = false;
        }
      }

      // ---------------------------------------------------------------
      // 5. NEON SIMD & Scalar FP Core
      // ---------------------------------------------------------------
      else if ((Op0 & 0x7u) == 0x7u && ((Insn >> 28) & 1u) == 0u) {
        bool Q = (Insn >> 30) & 1u;
        bool U = (Insn >> 29) & 1u;
        uint32_t SizeBits = (Insn >> 22) & 3u;
        uint32_t Rm = (Insn >> 16) & 31u;
        uint32_t Opc5 = (Insn >> 11) & 0x1Fu;
        uint32_t Rn = (Insn >> 5) & 31u;
        uint32_t Rd = Insn & 31u;
        OpSize ElemSz = (SizeBits == 0u) ? OpSize::i8Bit
                      : (SizeBits == 1u) ? OpSize::i16Bit
                      : (SizeBits == 2u) ? OpSize::i32Bit
                                         : OpSize::i64Bit;
        if (((Insn >> 24) & 1u) == 0u && ((Insn >> 21) & 1u) == 1u && ((Insn >> 10) & 1u) == 1u) { // 3-same
          Ref V1 = B.ReadVec(Rn);
          Ref V2 = B.ReadVec(Rm);
          Ref Res = nullptr;
          constexpr OpSize VecSz = OpSize::i128Bit;
          if (Opc5 == 0x10u && !U) Res = Emitter._VAdd(VecSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x10u && U) Res = Emitter._VSub(VecSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x01u && (Q || SizeBits != 3u)) { // UQADD / SQADD
            Res = U ? Emitter._VUQAdd(VecSz, ElemSz, V1, V2).Node : Emitter._VSQAdd(VecSz, ElemSz, V1, V2).Node;
          } else if (Opc5 == 0x05u && (Q || SizeBits != 3u)) { // UQSUB / SQSUB
            Res = U ? Emitter._VUQSub(VecSz, ElemSz, V1, V2).Node : Emitter._VSQSub(VecSz, ElemSz, V1, V2).Node;
          } else if (Opc5 == 0x13u && !U) Res = Emitter._VMul(VecSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x03u && !U && SizeBits == 0u) Res = Emitter._VAnd(VecSz, V1, V2).Node;
          else if (Opc5 == 0x03u && !U && SizeBits == 1u) Res = Emitter._VAnd(VecSz, V1, Emitter._VNot(VecSz, V2).Node).Node; // BIC
          else if (Opc5 == 0x03u && !U && SizeBits == 2u) Res = Emitter._VOr(VecSz, V1, V2).Node; // ORR / MOV
          else if (Opc5 == 0x03u && !U && SizeBits == 3u) Res = Emitter._VOr(VecSz, V1, Emitter._VNot(VecSz, V2).Node).Node; // ORN
          else if (Opc5 == 0x03u && U && SizeBits == 0u) Res = Emitter._VXor(VecSz, V1, V2).Node; // EOR
          else if (Opc5 == 0x03u && U && SizeBits == 1u) { // BSL: (Vd & Vn) | (~Vd & Vm)
            Ref Vd = B.ReadVec(Rd);
            Res = Emitter._VXor(VecSz, V2, Emitter._VAnd(VecSz, Vd, Emitter._VXor(VecSz, V1, V2).Node).Node).Node;
          } else if (Opc5 == 0x03u && U && SizeBits == 2u) { // BIT: (Vm & Vn) | (~Vm & Vd)
            Ref Vd = B.ReadVec(Rd);
            Res = Emitter._VXor(VecSz, Vd, Emitter._VAnd(VecSz, V2, Emitter._VXor(VecSz, V1, Vd).Node).Node).Node;
          } else if (Opc5 == 0x03u && U && SizeBits == 3u) { // BIF: (~Vm & Vn) | (Vm & Vd)
            Ref Vd = B.ReadVec(Rd);
            Res = Emitter._VXor(VecSz, V1, Emitter._VAnd(VecSz, V2, Emitter._VXor(VecSz, Vd, V1).Node).Node).Node;
          } else if (Opc5 == 0x11u && U) Res = Emitter._VCMPEQ(VecSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x11u && !U && (Q || SizeBits != 3u)) { // CMTST: all bits set in lanes with a nonzero intersection.
            Ref Bits = Emitter._VAnd(VecSz, V1, V2).Node;
            Ref Zero = Emitter._VectorImm(VecSz, OpSize::i8Bit, 0).Node;
            Res = Emitter._VNot(VecSz, Emitter._VCMPEQ(VecSz, ElemSz, Bits, Zero).Node).Node;
          } else if (Opc5 == 0x07u && !U && (Q || SizeBits != 3u)) { // CMGE (signed)
            Res = Emitter._VNot(VecSz, Emitter._VCMPGT(VecSz, ElemSz, V2, V1).Node).Node;
          } else if (Opc5 == 0x06u && !U) Res = Emitter._VCMPGT(VecSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x06u && U) Res = Emitter._VUCMPGT(VecSz, ElemSz, V1, V2).Node;
          else if (Opc5 == 0x07u && U) { // CMHS (unsigned >=)
            Res = Emitter._VOr(VecSz, Emitter._VUCMPGT(VecSz, ElemSz, V1, V2).Node,
                               Emitter._VCMPEQ(VecSz, ElemSz, V1, V2).Node).Node;
          } else if (Opc5 == 0x08u) { // SSHL / USHL (signed shift amount: >=0 left, <0 right)
            Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
            Ref NegShift = Emitter._VSub(VecSz, ElemSz, ZeroVec, V2).Node;
            Ref Left = Emitter._VUShl(VecSz, ElemSz, V1, V2, false).Node;
            Ref Right = U ? Emitter._VUShr(VecSz, ElemSz, V1, NegShift, false).Node
                          : Emitter._VSShr(VecSz, ElemSz, V1, NegShift, false).Node;
            Ref IsNeg = Emitter._VCMPGT(VecSz, ElemSz, ZeroVec, V2).Node;
            Res = Emitter._VXor(VecSz, Left, Emitter._VAnd(VecSz, IsNeg, Emitter._VXor(VecSz, Right, Left).Node).Node).Node;
          } else if (Opc5 == 0x1Cu && (Q || !(SizeBits & 1u)) && (U || SizeBits < 2u)) { // FCMEQ / FCMGE / FCMGT
            const OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            if (!U) Res = Emitter._VFCMPEQ(VecSz, FElem, V1, V2).Node;
            else if (SizeBits & 2u) Res = Emitter._VFCMPLT(VecSz, FElem, V2, V1).Node;
            else Res = Emitter._VFCMPLE(VecSz, FElem, V2, V1).Node;
          } else if (Opc5 == 0x1Au) { // Vector Float Add/Sub
            OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            bool IsSub = (SizeBits >> 1) & 1u;
            if (!U) Res = IsSub ? Emitter._VFSub(VecSz, FElem, V1, V2).Node : Emitter._VFAdd(VecSz, FElem, V1, V2).Node;
          } else if (Opc5 == 0x1Bu && U && (SizeBits & 2u) == 0u) { // Vector FMUL
            OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            Res = Emitter._VFMul(VecSz, FElem, V1, V2).Node;
          } else if (Opc5 == 0x12u && U) { // MLS
            Res = Emitter._VSub(VecSz, ElemSz, B.ReadVec(Rd), Emitter._VMul(VecSz, ElemSz, V1, V2).Node).Node;
          } else if (Opc5 == 0x19u && !U) { // FMLA (bit 23=0) / FMLS (bit 23=1)
            OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            bool IsSub = (SizeBits & 2u) != 0u;
            Ref Prod = Emitter._VFMul(VecSz, FElem, V1, V2).Node;
            Res = IsSub ? Emitter._VFSub(VecSz, FElem, B.ReadVec(Rd), Prod).Node
                        : Emitter._VFAdd(VecSz, FElem, B.ReadVec(Rd), Prod).Node;
          } else if (Opc5 == 0x1Fu && U && (SizeBits & 2u) == 0u) { // Vector FDIV
            OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            Res = Emitter._VFDiv(VecSz, FElem, V1, V2).Node;
          } else if ((Opc5 == 0x1Eu || Opc5 == 0x18u) && !U) { // Vector FMAX/FMIN (0x1E), FMAXNM/FMINNM (0x18)
            OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
            bool IsMin = (SizeBits >> 1) & 1u;
            Res = IsMin ? Emitter._VFMin(VecSz, FElem, V1, V2).Node : Emitter._VFMax(VecSz, FElem, V1, V2).Node;
          } else if ((Opc5 == 0x0Cu || Opc5 == 0x0Du) && SizeBits < 3u) { // SMAX/UMAX (0x0C), SMIN/UMIN (0x0D)
            bool IsMin = (Opc5 == 0x0Du);
            Res = IsMin
              ? (U ? Emitter._VUMin(VecSz, ElemSz, V1, V2).Node : Emitter._VSMin(VecSz, ElemSz, V1, V2).Node)
              : (U ? Emitter._VUMax(VecSz, ElemSz, V1, V2).Node : Emitter._VSMax(VecSz, ElemSz, V1, V2).Node);
          } else if (Opc5 == 0x14u || Opc5 == 0x15u || (Opc5 == 0x17u && !U)) { // SMAXP/UMAXP (0x14), SMINP/UMINP (0x15), ADDP (0x17, U=0)
            bool IsAddp = (Opc5 == 0x17u);
            bool IsMin = (Opc5 == 0x15u);
            Ref Left = V1;
            Ref Right = V2;
            if (!Q) {
              Ref Combined = Emitter._VInsElement(VecSz, OpSize::i64Bit, 1, 0, Left, Right).Node;
              Left = Combined;
              Right = Emitter._VectorImm(VecSz, OpSize::i8Bit, 0).Node;
            }
            Ref Even = Emitter._VUnZip(VecSz, ElemSz, Left, Right).Node;
            Ref Odd = Emitter._VUnZip2(VecSz, ElemSz, Left, Right).Node;
            if (IsAddp) {
              Res = Emitter._VAdd(VecSz, ElemSz, Even, Odd).Node;
            } else {
              Res = IsMin
                ? (U ? Emitter._VUMin(VecSz, ElemSz, Even, Odd).Node : Emitter._VSMin(VecSz, ElemSz, Even, Odd).Node)
                : (U ? Emitter._VUMax(VecSz, ElemSz, Even, Odd).Node : Emitter._VSMax(VecSz, ElemSz, Even, Odd).Node);
            }
          }
          if (Res) {
            if (!Q) Res = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, Res, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, Res);
          } else {
            Handled = false;
          }
        } else if (((Insn >> 24) & 0x3Fu) == 0x0Eu && ((Insn >> 21) & 1u) == 0u &&
                   ((Insn >> 15) & 1u) == 0u && ((Insn >> 10) & 3u) == 2u) { // UZP1/TRN1/ZIP1/UZP2/TRN2/ZIP2
          uint32_t PermOpc = (Insn >> 12) & 7u;
          OpSize PermVecSz = Q ? OpSize::i128Bit : OpSize::i64Bit;
          Ref V = nullptr;
          if (Q || SizeBits < 3u) {
            Ref V1 = B.ReadVec(Rn);
            Ref V2 = B.ReadVec(Rm);
            switch (PermOpc) {
            case 1u: V = Emitter._VUnZip(PermVecSz, ElemSz, V1, V2).Node; break;
            case 2u: V = Emitter._VTrn(PermVecSz, ElemSz, V1, V2).Node; break;
            case 3u: V = Emitter._VZip(PermVecSz, ElemSz, V1, V2).Node; break;
            case 5u: V = Emitter._VUnZip2(PermVecSz, ElemSz, V1, V2).Node; break;
            case 6u: V = Emitter._VTrn2(PermVecSz, ElemSz, V1, V2).Node; break;
            case 7u: V = Emitter._VZip2(PermVecSz, ElemSz, V1, V2).Node; break;
            default: break;
            }
          }
          if (V) {
            B.WriteVec(Rd, V);
          } else {
            Handled = false;
          }
        } else if ((Insn & 0xBFFFFC00u) == 0x0E201800u) { // REV16
          Ref Src = B.ReadVec(Rn);
          Ref Hi = Emitter._VShlI(OpSize::i128Bit, OpSize::i16Bit, Src, 8).Node;
          Ref Lo = Emitter._VUShrI(OpSize::i128Bit, OpSize::i16Bit, Src, 8).Node;
          Ref V = Emitter._VOr(OpSize::i128Bit, Hi, Lo).Node;
          if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBF3FFC00u) == 0x0E200800u && SizeBits < 3u) { // REV64
          Ref V = Emitter._VRev64(OpSize::i128Bit, ElemSz, B.ReadVec(Rn)).Node;
          if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBF3FFC00u) == 0x2E200800u && SizeBits < 2u) { // REV32
          Ref V = Emitter._VRev32(OpSize::i128Bit, ElemSz, B.ReadVec(Rn)).Node;
          if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBFE08C00u) == 0x0E000000u) { // TBL / TBX (1..4 table registers)
          uint32_t Len = (Insn >> 13) & 3u;
          bool IsTbx = ((Insn >> 12) & 1u) != 0u;
          Ref Idx = B.ReadVec(Rm);
          Ref T0 = B.ReadVec(Rn);
          Ref V = nullptr;
          if (!IsTbx) {
            if (Len == 0u) {
              V = Emitter._VTBL1(OpSize::i128Bit, T0, Idx).Node;
            } else if (Len == 1u) {
              V = Emitter._VTBL2(OpSize::i128Bit, T0, B.ReadVec((Rn + 1u) & 31u), Idx).Node;
            } else if (Len == 2u) {
              Ref V01 = Emitter._VTBL2(OpSize::i128Bit, T0, B.ReadVec((Rn + 1u) & 31u), Idx).Node;
              Ref Idx2 = Emitter._VSub(OpSize::i128Bit, OpSize::i8Bit, Idx, Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 32).Node).Node;
              Ref V2 = Emitter._VTBL1(OpSize::i128Bit, B.ReadVec((Rn + 2u) & 31u), Idx2).Node;
              V = Emitter._VOr(OpSize::i128Bit, V01, V2).Node;
            } else {
              Ref V01 = Emitter._VTBL2(OpSize::i128Bit, T0, B.ReadVec((Rn + 1u) & 31u), Idx).Node;
              Ref Idx2 = Emitter._VSub(OpSize::i128Bit, OpSize::i8Bit, Idx, Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 32).Node).Node;
              Ref V23 = Emitter._VTBL2(OpSize::i128Bit, B.ReadVec((Rn + 2u) & 31u), B.ReadVec((Rn + 3u) & 31u), Idx2).Node;
              V = Emitter._VOr(OpSize::i128Bit, V01, V23).Node;
            }
          } else {
            V = B.ReadVec(Rd);
            for (uint32_t I = 0u; I <= Len; ++I) {
              Ref Tbl = (I == 0u) ? T0 : B.ReadVec((Rn + I) & 31u);
              Ref CurIdx = (I == 0u)
                ? Idx
                : Emitter._VSub(OpSize::i128Bit, OpSize::i8Bit, Idx, Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, static_cast<uint8_t>(I * 16u)).Node).Node;
              V = Emitter._VTBX1(OpSize::i128Bit, V, Tbl, CurIdx).Node;
            }
          }
          if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0x9F20CC00u) == 0x0E200000u && SizeBits < 3u) { // S/U ADDL, ADDW, SUBL, SUBW and upper halves
          const bool WideFirst = (Insn & (1u << 12)) != 0;
          const bool Subtract = (Insn & (1u << 13)) != 0;
          const OpSize WideSize = static_cast<OpSize>(2u << SizeBits);
          auto Widen = [&](Ref V) {
            if (U) return Q ? Emitter._VUXTL2(OpSize::i128Bit, ElemSz, V).Node : Emitter._VUXTL(OpSize::i128Bit, ElemSz, V).Node;
            return Q ? Emitter._VSXTL2(OpSize::i128Bit, ElemSz, V).Node : Emitter._VSXTL(OpSize::i128Bit, ElemSz, V).Node;
          };
          Ref Left = WideFirst ? B.ReadVec(Rn) : Widen(B.ReadVec(Rn));
          Ref Right = Widen(B.ReadVec(Rm));
          B.WriteVec(Rd, Subtract ? Emitter._VSub(OpSize::i128Bit, WideSize, Left, Right).Node
                                  : Emitter._VAdd(OpSize::i128Bit, WideSize, Left, Right).Node);
        } else if ((Insn & 0x9F20FC00u) == 0x0E20C000u && SizeBits < 3u) { // SMULL/SMULL2/UMULL/UMULL2
          Ref V1 = B.ReadVec(Rn);
          Ref V2 = B.ReadVec(Rm);
          Ref Res = U ? (Q ? Emitter._VUMull2(OpSize::i128Bit, ElemSz, V1, V2).Node : Emitter._VUMull(OpSize::i128Bit, ElemSz, V1, V2).Node)
                      : (Q ? Emitter._VSMull2(OpSize::i128Bit, ElemSz, V1, V2).Node : Emitter._VSMull(OpSize::i128Bit, ElemSz, V1, V2).Node);
          B.WriteVec(Rd, Res);
        } else if ((Insn & 0x9F3FFC00u) == 0x0E21D800u && (SizeBits & 2u) == 0u) { // SCVTF / UCVTF Vd, Vn (vector)
          OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
          Ref Src = B.ReadVec(Rn);
          Ref V;
          if (!U) {
            V = Emitter._Vector_SToF(OpSize::i128Bit, FElem, Src).Node;
          } else {
            // Exact IEEE-754 RNE unsigned->float via branchless shift-right-1 + sticky bit
            // (matches scalar 64-bit UCVTF below, zero double-rounding).
            Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
            Ref SignMask = Emitter._VCMPGT(OpSize::i128Bit, FElem, ZeroVec, Src).Node;
            Ref OneVec = Emitter._VDupFromGPR(OpSize::i128Bit, FElem, B.Const(FElem, 1)).Node;
            Ref Shift = Emitter._VAnd(OpSize::i128Bit, SignMask, OneVec).Node;
            Ref Round = Emitter._VAnd(OpSize::i128Bit, Src, Shift).Node;
            Ref Mant = Emitter._VOr(OpSize::i128Bit, Emitter._VUShr(OpSize::i128Bit, FElem, Src, Shift, false).Node, Round).Node;
            Ref F = Emitter._Vector_SToF(OpSize::i128Bit, FElem, Mant).Node;
            Ref Addend = Emitter._VAnd(OpSize::i128Bit, F, SignMask).Node;
            V = Emitter._VFAdd(OpSize::i128Bit, FElem, F, Addend).Node;
          }
          if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBFFFFC00u) == 0x0EA1B800u) { // FCVTZS Vd.{2s,4s}, Vn.{2s,4s}
          Ref V = Emitter._Vector_FToZS(Q ? OpSize::i128Bit : OpSize::i64Bit, OpSize::i32Bit, B.ReadVec(Rn)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBFFFFC00u) == 0x0E21A800u) { // FCVTNS Vd.{2s,4s}, Vn.{2s,4s}
          Ref V = Emitter._Vector_FToS(Q ? OpSize::i128Bit : OpSize::i64Bit, OpSize::i32Bit, B.ReadVec(Rn)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBF3FE800u) == 0x0E218800u) { // FRINTN/FRINTM/FRINTP/FRINTZ (vector)
          OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t ModeBits = (((SizeBits >> 1) & 1u) << 1) | ((Insn >> 12) & 1u);
          IR::RoundMode Mode = (ModeBits == 0u) ? IR::RoundMode::Nearest
                             : (ModeBits == 1u) ? IR::RoundMode::NegInfinity
                             : (ModeBits == 2u) ? IR::RoundMode::PosInfinity
                                                : IR::RoundMode::TowardsZero;
          Ref V = Emitter._Vector_FToI(Q ? OpSize::i128Bit : OpSize::i64Bit, FElem, B.ReadVec(Rn), Mode, true, true).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0x9F000400u) == 0x0F000000u && !U && ((Insn >> 22) & 2u) != 0u &&
                   (((Insn >> 12) & 0xFu) == 0x1u || ((Insn >> 12) & 0xFu) == 0x5u || ((Insn >> 12) & 0xFu) == 0x9u)) {
          // AdvSIMD by-element FMLA (0x1), FMLS (0x5), FMUL (0x9)
          const uint32_t ElemOpcode = (Insn >> 12) & 0xFu;
          const bool IsF64 = (SizeBits == 3u);
          const uint32_t L = (Insn >> 21) & 1u;
          const uint32_t H = (Insn >> 11) & 1u;
          if ((IsF64 && (!Q || L != 0u)) || (!IsF64 && SizeBits != 2u)) {
            Handled = false;
          } else {
            const OpSize FElem = IsF64 ? OpSize::i64Bit : OpSize::i32Bit;
            const uint32_t Index = IsF64 ? H : ((H << 1) | L);
            const Ref ElemBits = Emitter._VExtractToGPR(OpSize::i128Bit, FElem, B.ReadVec(Rm), static_cast<uint8_t>(Index)).Node;
            const Ref Dup = Emitter._VDupFromGPR(OpSize::i128Bit, FElem, ElemBits).Node;
            const Ref Prod = Emitter._VFMul(OpSize::i128Bit, FElem, B.ReadVec(Rn), Dup).Node;
            Ref Res = Prod;
            if (ElemOpcode == 0x1u) {
              Res = Emitter._VFAdd(OpSize::i128Bit, FElem, B.ReadVec(Rd), Prod).Node;
            } else if (ElemOpcode == 0x5u) {
              Res = Emitter._VFSub(OpSize::i128Bit, FElem, B.ReadVec(Rd), Prod).Node;
            }
            if (!Q) {
              Res = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, Res, B.Zero(OpSize::i64Bit)).Node;
            }
            B.WriteVec(Rd, Res);
          }
        } else if ((Q || SizeBits != 3u) &&
                   ((Insn & 0x9F3FFC00u) == 0x0E208800u || (Insn & 0x9F3FFC00u) == 0x0E209800u ||
                    (Insn & 0xBF3FFC00u) == 0x0E20A800u)) { // CMGT, CMGE, CMEQ, CMLE, CMLT against zero
          constexpr OpSize VecSz = OpSize::i128Bit;
          Ref Zero = Emitter._VectorImm(VecSz, OpSize::i8Bit, 0).Node;
          Ref Src = B.ReadVec(Rn);
          Ref V;
          switch (Insn & 0xBF3FFC00u) {
          case 0x0E208800u: V = Emitter._VCMPGT(VecSz, ElemSz, Src, Zero).Node; break;
          case 0x2E208800u: V = Emitter._VNot(VecSz, Emitter._VCMPGT(VecSz, ElemSz, Zero, Src).Node).Node; break;
          case 0x0E209800u: V = Emitter._VCMPEQ(VecSz, ElemSz, Src, Zero).Node; break;
          case 0x2E209800u: V = Emitter._VNot(VecSz, Emitter._VCMPGT(VecSz, ElemSz, Src, Zero).Node).Node; break;
          default: V = Emitter._VCMPGT(VecSz, ElemSz, Zero, Src).Node; break;
          }
          if (!Q) V = Emitter._VInsGPR(VecSz, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0x9F3FFC00u) == 0x0E303800u && SizeBits < 3u && (Q || SizeBits != 2u)) { // SADDLV / UADDLV
          Ref Input = B.ReadVec(Rn);
          const OpSize Wide = static_cast<OpSize>(2u << SizeBits);
          Ref Value = U ? Emitter._VUXTL(OpSize::i128Bit, ElemSz, Input).Node
                        : Emitter._VSXTL(OpSize::i128Bit, ElemSz, Input).Node;
          if (Q) {
            Ref High = U ? Emitter._VUXTL2(OpSize::i128Bit, ElemSz, Input).Node
                         : Emitter._VSXTL2(OpSize::i128Bit, ElemSz, Input).Node;
            Value = Emitter._VAdd(OpSize::i128Bit, Wide, Value, High).Node;
          }
          B.WriteVec(Rd, Emitter._VAddV(OpSize::i128Bit, Wide, Value).Node);
        } else if (((Insn & 0xBF3FFC00u) == 0x0E31B800u || (Insn & 0x9F3EFC00u) == 0x0E30A800u) &&
                   SizeBits < 3 && (Q || SizeBits != 2)) { // ADDV / UMAXV / UMINV / SMAXV / SMINV
          const bool Sum = (Insn & (1u << 12)) != 0;
          const bool Min = !Sum && (Insn & (1u << 16));
          Ref Input = B.ReadVec(Rn);
          Ref Sign = nullptr;
          if (!Sum && !U) {
            // Flip each lane's sign bit to compare signed values in unsigned order.
            Sign = B.Const32(1u << ((8u << SizeBits) - 1u));
            Ref Mask = Emitter._VDupFromGPR(OpSize::i128Bit, ElemSz, Sign).Node;
            Input = Emitter._VXor(OpSize::i128Bit, Input, Mask).Node;
          }
          if (!Q) {
            // Reductions consume all 128 bits. Fill the unused lanes with the identity.
            Ref Identity = Min ? B.Const64(UINT64_MAX) : B.Zero(OpSize::i64Bit);
            Input = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, Input, Identity).Node;
          }
          Ref Value = Sum ? Emitter._VAddV(OpSize::i128Bit, ElemSz, Input).Node
                      : Min ? Emitter._VUMinV(OpSize::i128Bit, ElemSz, Input).Node
                            : Emitter._VUMaxV(OpSize::i128Bit, ElemSz, Input).Node;
          if (Sign) {
            Ref Zero = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
            Ref LowSign = Emitter._VInsGPR(OpSize::i128Bit, ElemSz, 0, Zero, Sign).Node;
            Value = Emitter._VXor(OpSize::i128Bit, Value, LowSign).Node;
          }
          B.WriteVec(Rd, Value);
        } else if ((Insn & 0x9FBFFC00u) == 0x0EA0F800u && (Q || !(SizeBits & 1u))) { // FABS / FNEG
          const OpSize FElem = (SizeBits & 1u) ? OpSize::i64Bit : OpSize::i32Bit;
          Ref Src = B.ReadVec(Rn);
          Ref V = U ? Emitter._VFNeg(OpSize::i128Bit, FElem, Src).Node : Emitter._VFAbs(OpSize::i128Bit, FElem, Src).Node;
          if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBFFFFC00u) == 0x0E205800u) { // CNT Vd.{8b,16b}, Vn.{8b,16b}
          Ref V = Emitter._VPopcount(OpSize::i128Bit, OpSize::i8Bit, B.ReadVec(Rn)).Node;
          if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBFFFFC00u) == 0x2E205800u) { // NOT / MVN Vd.{8b,16b}, Vn.{8b,16b}
          Ref V = Emitter._VNot(OpSize::i128Bit, B.ReadVec(Rn)).Node;
          if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBF3FFC00u) == 0x0E20B800u || (Insn & 0xBF3FFC00u) == 0x2E20B800u) { // ABS / NEG (vector)
          bool IsNeg = ((Insn >> 29) & 1u) != 0u;
          Ref V = IsNeg ? Emitter._VNeg(OpSize::i128Bit, ElemSz, B.ReadVec(Rn)).Node
                        : Emitter._VAbs(OpSize::i128Bit, ElemSz, B.ReadVec(Rn)).Node;
          if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
          B.WriteVec(Rd, V);
        } else if ((Insn & 0xBF3FFC00u) == 0x0E212800u) { // XTN (narrow low half of each element)
          OpSize NarrowElem = (SizeBits == 0u) ? OpSize::i16Bit : (SizeBits == 1u) ? OpSize::i32Bit : OpSize::i64Bit;
          B.WriteVec(Rd, Emitter._VUShrNI(OpSize::i128Bit, NarrowElem, B.ReadVec(Rn), 0).Node);
        } else if ((Insn & 0xBF80FC00u) == 0x0F008400u && ((Insn >> 19) & 0xFu) != 0u) { // SHRN
          uint32_t ImmH = (Insn >> 19) & 0xFu;
          uint32_t ImmB = (Insn >> 16) & 0x7u;
          uint32_t Imm7 = (ImmH << 3) | ImmB;
          OpSize NarrowElem = OpSize::i16Bit;
          uint32_t Shift = 0;
          if (ImmH == 1u) {
            NarrowElem = OpSize::i16Bit;
            Shift = 16u - Imm7;
          } else if (ImmH <= 3u) {
            NarrowElem = OpSize::i32Bit;
            Shift = 32u - Imm7;
          } else {
            NarrowElem = OpSize::i64Bit;
            Shift = 64u - Imm7;
          }
          B.WriteVec(Rd, Emitter._VUShrNI(OpSize::i128Bit, NarrowElem, B.ReadVec(Rn), static_cast<uint8_t>(Shift)).Node);
        } else if ((Insn & 0xFFE08400u) == 0x6E000400u) { // INS (element): Vd.T[dst] = Vn.T[src]
          uint32_t Imm5 = (Insn >> 16) & 0x1Fu;
          uint32_t Imm4 = (Insn >> 11) & 0xFu;
          uint32_t Tz = static_cast<uint32_t>(__builtin_ctz(Imm5 | 0x20u));
          OpSize ESz = (Tz == 0u) ? OpSize::i8Bit : (Tz == 1u) ? OpSize::i16Bit : (Tz == 2u) ? OpSize::i32Bit : OpSize::i64Bit;
          uint32_t DstIdx = Imm5 >> (Tz + 1u);
          uint32_t SrcIdx = Imm4 >> Tz;
          B.WriteVec(Rd, Emitter._VInsElement(OpSize::i128Bit, ESz, DstIdx, SrcIdx, B.ReadVec(Rd), B.ReadVec(Rn)).Node);
        } else if ((Insn & 0xBF208400u) == 0x2E000000u) { // EXT
          const uint32_t Imm4 = (Insn >> 11) & 0xFu;
          if (!Q && Imm4 >= 8u) {
            Handled = false;
          } else {
            // VExtr takes the lower operand first, but selects lanes starting
            // from VectorUpper. Arm EXT starts at Vn and continues into Vm.
            const OpSize Width = Q ? OpSize::i128Bit : OpSize::i64Bit;
            Ref V = Emitter._VExtr(Width, OpSize::i8Bit, B.ReadVec(Rm), B.ReadVec(Rn), static_cast<uint8_t>(Imm4)).Node;
            if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, V);
          }
        } else if ((Insn & 0xBF208400u) == 0x0E000400u) { // DUP (general) / INS (general) / UMOV
          uint32_t Imm5 = (Insn >> 16) & 0x1Fu;
          uint32_t Tz = static_cast<uint32_t>(__builtin_ctz(Imm5 | 0x20u));
          OpSize ESz = (Tz == 0u) ? OpSize::i8Bit : (Tz == 1u) ? OpSize::i16Bit : (Tz == 2u) ? OpSize::i32Bit : OpSize::i64Bit;
          uint32_t Idx = Imm5 >> (Tz + 1u);
          bool IsIns = (Insn & 0x40000000u) != 0u && ((Insn >> 10) & 0x3Fu) == 0x07u;
          if ((Insn & 0xBFE0FC00u) == 0x0E000400u && Tz <= 3u && (Q || Tz != 3u)) { // DUP Vd, Vn.T[idx]
            Ref Element = Emitter._VExtractToGPR(OpSize::i128Bit, ESz, B.ReadVec(Rn), Idx).Node;
            Ref V = Emitter._VDupFromGPR(OpSize::i128Bit, ESz, Element).Node;
            if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, V);
          } else if ((Insn & 0xFFE0FC00u) == 0x0E000C00u || (Insn & 0xFFE0FC00u) == 0x4E000C00u) { // DUP Vd, Xn/Wn
            Ref V = Emitter._VDupFromGPR(OpSize::i128Bit, ESz, B.ReadGPR(Rn, ESz == OpSize::i64Bit ? OpSize::i64Bit : OpSize::i32Bit, true)).Node;
            if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, V);
          } else if (IsIns || (Insn & 0xFFE0FC00u) == 0x4E001C00u) { // INS Vd.T[idx], Xn/Wn
            Ref Val = B.ReadGPR(Rn, ESz == OpSize::i64Bit ? OpSize::i64Bit : OpSize::i32Bit, true);
            B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, ESz, Idx, B.ReadVec(Rd), Val).Node);
          } else if ((Insn & 0xBFE0FC00u) == 0x0E002C00u && Tz < (Q ? 3u : 2u)) { // SMOV Wd/Xd, Vn.T[idx]
            const OpSize Dest = Q ? OpSize::i64Bit : OpSize::i32Bit;
            Ref Ext = Emitter._VExtractToGPR(OpSize::i128Bit, ESz, B.ReadVec(Rn), Idx).Node;
            B.WriteGPR(Rd, Emitter._Sbfe(Dest, static_cast<uint8_t>(8u << Tz), 0, Ext).Node, Dest, true);
          } else if ((Insn & 0xFFE0FC00u) == 0x0E003C00u || (Insn & 0xFFE0FC00u) == 0x4E003C00u) { // UMOV Wd/Xd, Vn.T[idx]
            Ref Ext = Emitter._VExtractToGPR(OpSize::i128Bit, ESz, B.ReadVec(Rn), Idx).Node;
            B.WriteGPR(Rd, Ext, ESz == OpSize::i64Bit ? OpSize::i64Bit : OpSize::i32Bit, true);
          } else {
            Handled = false;
          }
        } else if ((Insn & 0x9FF80C00u) == 0x0F000400u) { // MOVI (immediate vector zero/byte/32-bit)
          uint32_t Cmode = (Insn >> 12) & 0xFu;
          uint32_t Op = (Insn >> 29) & 1u;
          uint64_t Imm8 = (((Insn >> 16) & 0x7u) << 5) | ((Insn >> 5) & 0x1Fu);
          if (Cmode == 0xEu && Op == 1u) { // MOVI 64-bit byte mask
            uint64_t Pattern = 0;
            for (int BIdx = 0; BIdx < 8; ++BIdx) {
              if ((Imm8 >> BIdx) & 1u) Pattern |= (0xFFULL << (BIdx * 8));
            }
            Ref Vec = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 0, Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node, B.Const64(Pattern)).Node;
            if (Q) Vec = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, Vec, B.Const64(Pattern)).Node;
            B.WriteVec(Rd, Vec);
          } else if (Cmode == 0xEu && Op == 0u) { // MOVI Vd.8B/16B, #imm8
            Ref V = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i8Bit, B.Const32(static_cast<uint32_t>(Imm8))).Node;
            if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, V);
          } else if ((Cmode & 0xDu) == 0x8u) { // MOVI / MVNI 16-bit shifted (Cmode=8,10)
            uint16_t Val16 = static_cast<uint16_t>(Imm8 << ((Cmode & 2u) ? 8u : 0u));
            if (Op) Val16 = static_cast<uint16_t>(~Val16);
            Ref V = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i16Bit, B.Const32(Val16)).Node;
            if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, V);
          } else if ((Cmode & 0xDu) == 0x9u) { // ORR (Op=0) / BIC (Op=1) 16-bit shifted (Cmode=9,11)
            uint16_t Val16 = static_cast<uint16_t>(Imm8 << ((Cmode & 2u) ? 8u : 0u));
            Ref ImmV = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i16Bit, B.Const32(Val16)).Node;
            Ref Cur = B.ReadVec(Rd);
            Ref V = Op ? Emitter._VAnd(OpSize::i128Bit, Cur, Emitter._VNot(OpSize::i128Bit, ImmV).Node).Node
                       : Emitter._VOr(OpSize::i128Bit, Cur, ImmV).Node;
            if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, V);
          } else if ((Cmode & 0x9u) == 0x0u || (Cmode & 0xEu) == 0xCu) { // MOVI / MVNI 32-bit, LSL or MSL
            const bool MaskedShift = Cmode >= 12u;
            const uint32_t Shift = MaskedShift ? (Cmode == 12u ? 8u : 16u) : ((Cmode >> 1) * 8u);
            uint32_t Val32 = static_cast<uint32_t>(Imm8) << Shift;
            if (MaskedShift) Val32 |= (1u << Shift) - 1u;
            if (Op) Val32 = ~Val32;
            Ref V = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i32Bit, B.Const32(Val32)).Node;
            if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, V);
          } else if ((Cmode & 0x9u) == 0x1u) { // ORR (Op=0) / BIC (Op=1) 32-bit shifted
            uint32_t Val32 = static_cast<uint32_t>(Imm8) << ((Cmode >> 1) * 8u);
            Ref ImmV = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i32Bit, B.Const32(Val32)).Node;
            Ref Cur = B.ReadVec(Rd);
            Ref V = Op ? Emitter._VAnd(OpSize::i128Bit, Cur, Emitter._VNot(OpSize::i128Bit, ImmV).Node).Node
                       : Emitter._VOr(OpSize::i128Bit, Cur, ImmV).Node;
            if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, V);
          } else if (Cmode == 0xFu) { // FMOV (SIMD immediate)
            uint64_t Sign = (Imm8 >> 7) & 1u;
            uint64_t ExpTop = ((Imm8 >> 6) & 1u) ^ 1u;
            uint64_t ExpRest = (Imm8 >> 4) & 3u;
            uint64_t Mant = Imm8 & 0xFu;
            if (Op == 0u) {
              uint64_t Exp8 = (ExpTop << 7) | ((((Imm8 >> 6) & 1u) ? 0x1Fu : 0u) << 2) | ExpRest;
              uint32_t Bits32 = static_cast<uint32_t>((Sign << 31) | (Exp8 << 23) | (Mant << 19));
              Ref V = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i32Bit, B.Const32(Bits32)).Node;
              if (!Q) V = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, V, B.Zero(OpSize::i64Bit)).Node;
              B.WriteVec(Rd, V);
            } else {
              uint64_t Exp11 = (ExpTop << 10) | ((((Imm8 >> 6) & 1u) ? 0xFFu : 0u) << 2) | ExpRest;
              uint64_t Bits64 = (Sign << 63) | (Exp11 << 52) | (Mant << 48);
              Ref V = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i64Bit, B.Const64(Bits64)).Node;
              B.WriteVec(Rd, V);
            }
          } else {
            Handled = false;
          }
        } else if ((Insn & 0x9F800400u) == 0x0F000400u && ((Insn >> 19) & 0xFu) != 0u) { // Shift by immediate (SHL/SSHR/USHR/SXTL/UXTL)
          uint32_t ImmH = (Insn >> 19) & 0xFu;
          uint32_t ImmB = (Insn >> 16) & 0x7u;
          uint32_t Imm7 = (ImmH << 3) | ImmB;
          uint32_t Opcode = (Insn >> 11) & 0x1Fu;
          uint32_t Bits = (ImmH >= 8u) ? 64u : (ImmH >= 4u) ? 32u : (ImmH >= 2u) ? 16u : 8u;
          OpSize SElem = (Bits == 64u) ? OpSize::i64Bit : (Bits == 32u) ? OpSize::i32Bit : (Bits == 16u) ? OpSize::i16Bit : OpSize::i8Bit;
          Ref Vn = B.ReadVec(Rn);
          Ref Res = nullptr;
          if (Opcode == 0x0Au && !U) { // SHL
            uint32_t Shift = Imm7 - Bits;
            Res = Emitter._VShlI(OpSize::i128Bit, SElem, Vn, static_cast<uint8_t>(Shift)).Node;
          } else if (U && (Opcode == 0x08u || Opcode == 0x0Au) && (Q || Bits != 64u)) { // SRI / SLI
            const bool Left = Opcode == 0x0Au;
            const uint8_t Shift = Left ? Imm7 - Bits : 2u * Bits - Imm7;
            if (Shift == Bits) {
              Res = B.ReadVec(Rd);
            } else {
              const uint64_t Keep = Left ? (1ULL << Shift) - 1 : UINT64_MAX << (Bits - Shift);
              Ref Mask = Emitter._VDupFromGPR(OpSize::i128Bit, SElem, B.Const64(Keep)).Node;
              Ref Old = Emitter._VAnd(OpSize::i128Bit, Mask, B.ReadVec(Rd)).Node;
              Ref Value = Left ? Emitter._VShlI(OpSize::i128Bit, SElem, Vn, Shift).Node
                               : Emitter._VUShrI(OpSize::i128Bit, SElem, Vn, Shift).Node;
              Res = Emitter._VOr(OpSize::i128Bit, Old, Value).Node;
            }
          } else if ((Opcode == 0x00u || Opcode == 0x02u) && (Q || Bits != 64u)) { // SSHR / USHR / SSRA / USRA
            const uint8_t Shift = static_cast<uint8_t>(Bits * 2u - Imm7);
            if (U && Shift == Bits) {
              Res = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
            } else {
              Res = U ? Emitter._VUShrI(OpSize::i128Bit, SElem, Vn, Shift).Node
                      : Emitter._VSShrI(OpSize::i128Bit, SElem, Vn, Shift == Bits ? Shift - 1 : Shift).Node;
            }
            if (Opcode == 0x02u) {
              Res = Emitter._VAdd(OpSize::i128Bit, SElem, B.ReadVec(Rd), Res).Node;
            }
          } else if (Opcode == 0x14u && (ImmH & (ImmH - 1u)) == 0u && ImmB == 0u && ImmH < 8u) { // SXTL / UXTL (SSHLL/USHLL #0)
            Res = U ? (Q ? Emitter._VUXTL2(OpSize::i128Bit, SElem, Vn).Node : Emitter._VUXTL(OpSize::i128Bit, SElem, Vn).Node)
                    : (Q ? Emitter._VSXTL2(OpSize::i128Bit, SElem, Vn).Node : Emitter._VSXTL(OpSize::i128Bit, SElem, Vn).Node);
            B.WriteVec(Rd, Res);
            Res = nullptr;
            Q = true;
          } else {
            Handled = false;
          }
          if (Res) {
            if (!Q) Res = Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, Res, B.Zero(OpSize::i64Bit)).Node;
            B.WriteVec(Rd, Res);
          }
        } else {
          Handled = false;
        }
      }
      // Scalar FP (Data processing - scalar floating-point & conversion, incl. 3-source FMADD/FMSUB)
      else if ((Op0 & 0x7u) == 0x7u && ((Insn >> 28) & 1u) == 1u) {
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
          else if (Opc >= 4u && Opc <= 7u) { // FMAX (4), FMIN (5), FMAXNM (6), FMINNM (7)
            Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
            Ref Raw = (Opc & 1u) ? Emitter._VFMinScalarInsert(OpSize::i128Bit, FpSz, V1, V2, true).Node
                                 : Emitter._VFMaxScalarInsert(OpSize::i128Bit, FpSz, V1, V2, true).Node;
            Ref Lane0 = Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, Raw, 0).Node;
            Res = Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, Lane0).Node;
          }
          else Handled = false;
          if (Res) B.WriteVec(Rd, Res);
        } else if ((Insn & 0x5F207C00u) == 0x1E204000u && (FType == 0u || FType == 1u)) { // FP 1-source
          uint32_t Opc = (Insn >> 15) & 0x3Fu;
          Ref V1 = B.ReadVec(Rn);
          Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
          if (Opc == 0u) { // FMOV
            Ref Val = Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, V1, 0).Node;
            B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, Val).Node);
          } else if (Opc == 1u) { // FABS (clear sign bit in lane 0)
            Ref Abs = Emitter._VFAbs(OpSize::i128Bit, FpSz, V1).Node;
            Ref Val = Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, Abs, 0).Node;
            B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, Val).Node);
          } else if (Opc == 2u) { // FNEG
            Ref Neg = Emitter._VFNeg(OpSize::i128Bit, FpSz, V1).Node;
            Ref Val = Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, Neg, 0).Node;
            B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, Val).Node);
          } else if (Opc == 3u) {
            B.WriteVec(Rd, Emitter._VFSqrtScalarInsert(OpSize::i128Bit, FpSz, V1, V1, true).Node);
          } else if (Opc == 4u && FType == 1u) {
            B.WriteVec(Rd, Emitter._Float_FToF(OpSize::i32Bit, OpSize::i64Bit, V1, true).Node);
          } else if (Opc == 5u && FType == 0u) {
            B.WriteVec(Rd, Emitter._Float_FToF(OpSize::i64Bit, OpSize::i32Bit, V1, true).Node);
          } else if (Opc == 12u) { // FRINTA
            B.WriteVec(Rd, RoundTiesAway(V1, FpSz));
          } else if ((Opc >= 8u && Opc <= 11u) || Opc == 15u) { // FRINTN, FRINTP, FRINTM, FRINTZ, FRINTI
            IR::RoundMode Mode = (Opc == 15u) ? IR::RoundMode::Host
                               : (Opc == 8u) ? IR::RoundMode::Nearest
                               : (Opc == 9u) ? IR::RoundMode::PosInfinity
                               : (Opc == 10u) ? IR::RoundMode::NegInfinity
                                              : IR::RoundMode::TowardsZero;
            B.WriteVec(Rd, Emitter._VFToIScalarInsert(OpSize::i128Bit, FpSz, ZeroVec, V1, Mode, true, true).Node);
          } else {
            Handled = false;
          }
        } else if (((Insn & 0xFFA03C07u) == 0x1E202000u ||
                    (Insn & 0xFFA00C00u) == 0x1E200400u) && (FType == 0u || FType == 1u)) { // FCMP(E) / FCCMP(E)
          const bool Conditional = (Insn & (1u << 10)) != 0;
          bool CmpZero = !Conditional && (Insn & (1u << 3));
          Ref V1 = B.ReadVec(Rn);
          Ref V2 = CmpZero ? Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node : B.ReadVec(Rm);
          Ref EqM = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i32Bit, Emitter._VFCMPEQ(OpSize::i128Bit, FpSz, V1, V2).Node, 0).Node;
          Ref LtM = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i32Bit, Emitter._VFCMPLT(OpSize::i128Bit, FpSz, V1, V2).Node, 0).Node;
          Ref OrdM = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i32Bit, Emitter._VFCMPORD(OpSize::i128Bit, FpSz, V1, V2).Node, 0).Node;
          Ref NBit = Emitter._And(OpSize::i32Bit, LtM, B.Const32(0x80000000u)).Node;
          Ref ZBit = Emitter._And(OpSize::i32Bit, EqM, B.Const32(0x40000000u)).Node;
          Ref CBit = Emitter._And(OpSize::i32Bit, Emitter._Not(OpSize::i32Bit, LtM).Node, B.Const32(0x20000000u)).Node;
          Ref VBit = Emitter._And(OpSize::i32Bit, Emitter._Not(OpSize::i32Bit, OrdM).Node, B.Const32(0x10000000u)).Node;
          Ref Nzcv = Emitter._Or(OpSize::i32Bit, Emitter._Or(OpSize::i32Bit, NBit, ZBit).Node,
                                 Emitter._Or(OpSize::i32Bit, CBit, VBit).Node).Node;
          if (Conditional) {
            const uint32_t Cond = (Insn >> 12) & 15u;
            Ref Fallback = B.Const32((Insn & 15u) << 28);
            Nzcv = Emitter._NZCVSelect(OpSize::i32Bit, MapA64Cond(Cond), Nzcv, Fallback).Node;
          }
          Emitter._StoreNZCV(Nzcv);
        } else if ((Insn & 0x5F200C00u) == 0x1E200C00u && (FType == 0u || FType == 1u)) { // FCSEL
          uint32_t Cond = (Insn >> 12) & 0xFu;
          Ref TVal = Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, B.ReadVec(Rn), 0).Node;
          Ref FVal = Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, B.ReadVec(Rm), 0).Node;
          Ref Sel = Emitter._NZCVSelect(FpSz, MapA64Cond(Cond), TVal, FVal).Node;
          Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
          B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, Sel).Node);
        } else if ((Insn & 0x5F000000u) == 0x1F000000u && (FType == 0u || FType == 1u)) { // FMADD/FMSUB/FNMADD/FNMSUB
          bool O1 = (Insn >> 21) & 1u;
          bool O0 = (Insn >> 15) & 1u;
          uint32_t Ra = (Insn >> 10) & 31u;
          Ref V1 = B.ReadVec(Rn);
          Ref V2 = B.ReadVec(Rm);
          Ref Va = B.ReadVec(Ra);
          // O1 negates the whole sum. O0 subtracts the product from
          // the addend, so both bits set means product minus addend.
          constexpr OpSize Vec = OpSize::i128Bit;
          Ref Zero = Emitter._VectorImm(Vec, OpSize::i8Bit, 0).Node;
          Ref Result;
          if (!O1 && !O0) Result = Emitter._VFMLAScalarInsert(Vec, FpSz, Zero, V1, V2, Va).Node;
          else if (!O1) Result = Emitter._VFNMLAScalarInsert(Vec, FpSz, Zero, V1, V2, Va).Node;
          else if (!O0) Result = Emitter._VFNMLSScalarInsert(Vec, FpSz, Zero, V1, V2, Va).Node;
          else Result = Emitter._VFMLSScalarInsert(Vec, FpSz, Zero, V1, V2, Va).Node;
          B.WriteVec(Rd, Result);
        } else if ((Insn & 0x5F201FE0u) == 0x1E201000u && (FType == 0u || FType == 1u)) { // FMOV (imm)
          uint32_t Imm8 = (Insn >> 13) & 0xFFu;
          uint64_t Sign = (Imm8 >> 7) & 1u;
          uint64_t ExpTop = ((Imm8 >> 6) & 1u) ^ 1u;
          uint64_t ExpRest = (Imm8 >> 4) & 3u;
          uint64_t Mant = Imm8 & 0xFu;
          uint64_t Bits = 0;
          if (FType == 0u) {
            uint64_t Exp8 = (ExpTop << 7) | ((((Imm8 >> 6) & 1u) ? 0x1Fu : 0u) << 2) | ExpRest;
            Bits = (Sign << 31) | (Exp8 << 23) | (Mant << 19);
          } else {
            uint64_t Exp11 = (ExpTop << 10) | ((((Imm8 >> 6) & 1u) ? 0xFFu : 0u) << 2) | ExpRest;
            Bits = (Sign << 63) | (Exp11 << 52) | (Mant << 48);
          }
          Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
          B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, B.Const(FpSz, Bits)).Node);
        } else if ((Insn & 0xFFE0FC00u) == 0x5E000400u && (Rm & 15u) != 0u) { // MOV Bd/Hd/Sd/Dd, Vn.<T>[index]
          const uint32_t Shift = __builtin_ctz(Rm);
          const OpSize Lane = static_cast<OpSize>(1u << Shift);
          const uint8_t Index = static_cast<uint8_t>(Rm >> (Shift + 1u));
          Ref Zero = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
          B.WriteVec(Rd, Emitter._VInsElement(OpSize::i128Bit, Lane, 0, Index, Zero, B.ReadVec(Rn)).Node);
        } else if ((Insn & 0xFFFFFC00u) == 0x5EF1B800u) { // ADDP Dd, Vn.2D
          Ref Src = B.ReadVec(Rn);
          Ref Lo = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i64Bit, Src, 0).Node;
          Ref Hi = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i64Bit, Src, 1).Node;
          Ref Sum = Emitter._Add(OpSize::i64Bit, Lo, Hi).Node;
          Ref Zero = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
          B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 0, Zero, Sum).Node);
        } else if ((Insn & 0xDFE0FC00u) == 0x5EE08400u) { // ADD/SUB Dd, Dn, Dm
          Ref Left = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i64Bit, B.ReadVec(Rn), 0).Node;
          Ref Right = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i64Bit, B.ReadVec(Rm), 0).Node;
          Ref Value = (Insn & (1u << 29)) ? Emitter._Sub(OpSize::i64Bit, Left, Right).Node
                                          : Emitter._Add(OpSize::i64Bit, Left, Right).Node;
          Ref Zero = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
          B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 0, Zero, Value).Node);
        } else if ((Insn & 0xDFC0FC00u) == 0x5F400400u || (Insn & 0xFFC0FC00u) == 0x5F405400u) { // SSHR / USHR / SHL Dd, Dn, #imm
          const bool Left = (Insn & (1u << 14)) != 0;
          const bool Unsigned = (Insn & (1u << 29)) != 0;
          const uint32_t Imm = (Insn >> 16) & 63u;
          Ref Input = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i64Bit, B.ReadVec(Rn), 0).Node;
          Ref Value;
          if (Left) {
            Value = Emitter._Lshl(OpSize::i64Bit, Input, B.Const64(Imm)).Node;
          } else if (Unsigned) {
            Value = Imm ? Emitter._Lshr(OpSize::i64Bit, Input, B.Const64(64 - Imm)).Node : B.Zero(OpSize::i64Bit);
          } else {
            Value = Emitter._Ashr(OpSize::i64Bit, Input, B.Const64(Imm ? 64 - Imm : 63)).Node;
          }
          Ref Zero = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
          B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 0, Zero, Value).Node);
        } else if ((Insn & 0xFFBFFC00u) == 0x7EA1B800u) { // FCVTZU Sd, Sn / Dd, Dn
          const bool Wide = (Insn & (1u << 22)) != 0;
          const OpSize Sz = Wide ? OpSize::i64Bit : OpSize::i32Bit;
          Ref Value = FloatToUnsigned(B.ReadVec(Rn), Sz, Wide);
          Ref Zero = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
          B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, Sz, 0, Zero, Value).Node);
        } else if ((Insn & 0xFFBFFC00u) == 0x5EA1B800u) { // FCVTZS Sd, Sn / Dd, Dn
          const bool Wide = (Insn & (1u << 22)) != 0;
          const OpSize Sz = Wide ? OpSize::i64Bit : OpSize::i32Bit;
          Ref Value = FloatToSigned(B.ReadVec(Rn), Sz, Sz);
          Ref Zero = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
          B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, Sz, 0, Zero, Value).Node);
        } else if ((Insn & 0xDFBFFC00u) == 0x5E21D800u) { // SCVTF / UCVTF Sd, Sn / Dd, Dn (scalar SIMD)
          const bool IsU = ((Insn >> 29) & 1u) != 0u;
          const bool Is64 = ((Insn >> 22) & 1u) != 0u;
          const OpSize Sz = Is64 ? OpSize::i64Bit : OpSize::i32Bit;
          const Ref Src = Emitter._VExtractToGPR(OpSize::i128Bit, Sz, B.ReadVec(Rn), 0).Node;
          if (!IsU) {
            B.WriteVec(Rd, Emitter._Float_FromGPR_S(Sz, Sz, Src).Node);
          } else if (!Is64) {
            Ref S1 = Emitter._Bfe(OpSize::i64Bit, 32, 0, Src).Node;
            B.WriteVec(Rd, Emitter._Float_FromGPR_S(OpSize::i32Bit, OpSize::i64Bit, S1).Node);
          } else {
            Ref Mask = Emitter._Ashr(OpSize::i64Bit, Src, B.Const64(63)).Node;
            Ref Shift = Emitter._And(OpSize::i64Bit, Mask, B.Const64(1)).Node;
            Ref Round = Emitter._And(OpSize::i64Bit, Src, Shift).Node;
            Ref Mant = Emitter._Or(OpSize::i64Bit, Emitter._Lshr(OpSize::i64Bit, Src, Shift).Node, Round).Node;
            Ref F = Emitter._Float_FromGPR_S(OpSize::i64Bit, OpSize::i64Bit, Mant).Node;
            Ref MaskVec = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i64Bit, Mask).Node;
            Ref Addend = Emitter._VAnd(OpSize::i128Bit, F, MaskVec).Node;
            B.WriteVec(Rd, Emitter._VFAddScalarInsert(OpSize::i128Bit, OpSize::i64Bit, F, Addend, true).Node);
          }
        } else if ((Insn & 0xFFFFFC00u) == 0x9EAE0000u) { // FMOV Xd, Vn.D[1]
          Ref High = Emitter._VExtractToGPR(OpSize::i128Bit, OpSize::i64Bit, B.ReadVec(Rn), 1).Node;
          B.WriteGPR(Rd, High, OpSize::i64Bit, true);
        } else if ((Insn & 0xFFFFFC00u) == 0x9EAF0000u) { // FMOV Vd.D[1], Xn
          Ref High = B.ReadGPR(Rn, OpSize::i64Bit, true);
          B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, OpSize::i64Bit, 1, B.ReadVec(Rd), High).Node);
        } else if ((Insn & 0x7F200000u) == 0x1E200000u && ((Insn >> 10) & 0x3Fu) == 0u && (FType == 0u || FType == 1u)) {
          // SCVTF / UCVTF / FCVTZS / FMOV (GPR <-> FP)
          bool Is64 = (Insn >> 31) & 1u;
          OpSize GprSz = Is64 ? OpSize::i64Bit : OpSize::i32Bit;
          uint32_t Rmode = (Insn >> 19) & 3u;
          uint32_t Opc = (Insn >> 16) & 7u;
          if (Opc <= 1u) { // FCVT{N,P,M,Z}{S,U}
            Ref Input = B.ReadVec(Rn);
            if (Rmode != 3u && !(Rmode == 2u && Opc == 1u)) {
              const IR::RoundMode Mode = Rmode == 0u ? IR::RoundMode::Nearest
                                       : Rmode == 1u ? IR::RoundMode::PosInfinity
                                                     : IR::RoundMode::NegInfinity;
              Ref Zero = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
              Input = Emitter._VFToIScalarInsert(OpSize::i128Bit, FpSz, Zero, Input, Mode, true, true).Node;
            }
            Ref Value = Opc ? FloatToUnsigned(Input, FpSz, Is64) : FloatToSigned(Input, FpSz, GprSz);
            B.WriteGPR(Rd, Value, GprSz, true);
          } else if (Rmode == 0u && (Opc == 4u || Opc == 5u)) { // FCVTAS / FCVTAU
            Ref Rounded = RoundTiesAway(B.ReadVec(Rn), FpSz);
            Ref Value = Opc == 5u ? FloatToUnsigned(Rounded, FpSz, Is64) : FloatToSigned(Rounded, FpSz, GprSz);
            B.WriteGPR(Rd, Value, GprSz, true);
          } else if (Rmode == 0u && Opc == 2u) { // SCVTF
            Ref S1 = B.ReadGPR(Rn, GprSz, true);
            B.WriteVec(Rd, Emitter._Float_FromGPR_S(FpSz, GprSz, S1).Node);
          } else if (Rmode == 0u && Opc == 3u) { // UCVTF
            if (!Is64) {
              Ref S1 = Emitter._Bfe(OpSize::i64Bit, 32, 0, B.ReadGPR(Rn, OpSize::i32Bit, true)).Node;
              B.WriteVec(Rd, Emitter._Float_FromGPR_S(FpSz, OpSize::i64Bit, S1).Node);
            } else {
              Ref S1 = B.ReadGPR(Rn, OpSize::i64Bit, true);
              Ref Mask = Emitter._Ashr(OpSize::i64Bit, S1, B.Const64(63)).Node;
              Ref Shift = Emitter._And(OpSize::i64Bit, Mask, B.Const64(1)).Node;
              Ref Round = Emitter._And(OpSize::i64Bit, S1, Shift).Node;
              Ref Mant = Emitter._Or(OpSize::i64Bit, Emitter._Lshr(OpSize::i64Bit, S1, Shift).Node, Round).Node;
              Ref F = Emitter._Float_FromGPR_S(FpSz, OpSize::i64Bit, Mant).Node;
              Ref MaskVec = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i64Bit, Mask).Node;
              Ref Addend = Emitter._VAnd(OpSize::i128Bit, F, MaskVec).Node;
              B.WriteVec(Rd, Emitter._VFAddScalarInsert(OpSize::i128Bit, FpSz, F, Addend, true).Node);
            }
          } else if (Rmode == 0u && Opc == 6u) { // FMOV Xd/Wd, Dn/Sn
            B.WriteGPR(Rd, Emitter._VExtractToGPR(OpSize::i128Bit, FpSz, B.ReadVec(Rn), 0).Node, GprSz, true);
          } else if (Rmode == 0u && Opc == 7u) { // FMOV Dd/Sd, Xn/Wn
            B.WriteVec(Rd, Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node, B.ReadGPR(Rn, GprSz, true)).Node);
          } else {
            Handled = false;
          }
        } else if ((Insn & 0x7F200000u) == 0x1E000000u && (FType == 0u || FType == 1u)) {
          // Fixed-point SCVTF / UCVTF / FCVTZS / FCVTZU (GPR <-> FP, #fbits)
          const bool Is64 = (Insn >> 31) & 1u;
          const OpSize GprSz = Is64 ? OpSize::i64Bit : OpSize::i32Bit;
          const uint32_t Rmode = (Insn >> 19) & 3u;
          const uint32_t Opc = (Insn >> 16) & 7u;
          const uint32_t Scale = (Insn >> 10) & 0x3Fu;
          const uint32_t Fbits = 64u - Scale;
          if (Fbits == 0u || Fbits > (Is64 ? 64u : 32u)) {
            Handled = false;
          } else if (Rmode == 0u && (Opc == 2u || Opc == 3u)) { // SCVTF / UCVTF fixed-point
            Ref F {};
            if (Opc == 2u) {
              F = Emitter._Float_FromGPR_S(FpSz, GprSz, B.ReadGPR(Rn, GprSz, true)).Node;
            } else if (!Is64) {
              Ref S1 = Emitter._Bfe(OpSize::i64Bit, 32, 0, B.ReadGPR(Rn, OpSize::i32Bit, true)).Node;
              F = Emitter._Float_FromGPR_S(FpSz, OpSize::i64Bit, S1).Node;
            } else {
              Ref S1 = B.ReadGPR(Rn, OpSize::i64Bit, true);
              Ref Mask = Emitter._Ashr(OpSize::i64Bit, S1, B.Const64(63)).Node;
              Ref Shift = Emitter._And(OpSize::i64Bit, Mask, B.Const64(1)).Node;
              Ref Round = Emitter._And(OpSize::i64Bit, S1, Shift).Node;
              Ref Mant = Emitter._Or(OpSize::i64Bit, Emitter._Lshr(OpSize::i64Bit, S1, Shift).Node, Round).Node;
              Ref Base = Emitter._Float_FromGPR_S(FpSz, OpSize::i64Bit, Mant).Node;
              Ref MaskVec = Emitter._VDupFromGPR(OpSize::i128Bit, OpSize::i64Bit, Mask).Node;
              Ref Addend = Emitter._VAnd(OpSize::i128Bit, Base, MaskVec).Node;
              F = Emitter._VFAddScalarInsert(OpSize::i128Bit, FpSz, Base, Addend, true).Node;
            }
            const uint64_t ScaleBits = (FpSz == OpSize::i64Bit)
                ? (uint64_t{1023u - Fbits} << 52)
                : (uint64_t{127u - Fbits} << 23);
            Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
            Ref ScaleVec = Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, B.Const(FpSz, ScaleBits)).Node;
            B.WriteVec(Rd, Emitter._VFMulScalarInsert(OpSize::i128Bit, FpSz, F, ScaleVec, true).Node);
          } else if (Rmode == 3u && (Opc == 0u || Opc == 1u)) { // FCVTZS / FCVTZU fixed-point
            const uint64_t ScaleBits = (FpSz == OpSize::i64Bit)
                ? (uint64_t{1023u + Fbits} << 52)
                : (uint64_t{127u + Fbits} << 23);
            Ref ZeroVec = Emitter._VectorImm(OpSize::i128Bit, OpSize::i8Bit, 0).Node;
            Ref ScaleVec = Emitter._VInsGPR(OpSize::i128Bit, FpSz, 0, ZeroVec, B.Const(FpSz, ScaleBits)).Node;
            Ref Scaled = Emitter._VFMulScalarInsert(OpSize::i128Bit, FpSz, B.ReadVec(Rn), ScaleVec, true).Node;
            const OpSize TargetSz = Is64 ? OpSize::i64Bit : (Opc == 1u ? OpSize::i64Bit : OpSize::i32Bit);
            B.WriteGPR(Rd, Emitter._Float_ToGPR_ZS(TargetSz, FpSz, Scaled, true).Node, GprSz, true);
          } else {
            Handled = false;
          }
        } else {
          Handled = false;
        }
      } else if ((Op0 & 0xEu) != 0xAu) {
        Handled = false;
      }
  return Handled;
}

bool EmitArm64RegionToIR(IREmitter& Emitter,
                           const uint8_t* Code,
                           size_t CodeSize,
                           uint64_t BasePC,
                           uint64_t EntryPC,
                           uint32_t MaxInstructions,
                           uint32_t& OutDecodedInsns,
                           const Arm64SpeculativeCalleeHook* SpecHook) {
  OutDecodedInsns = 0;
  std::vector<uint64_t> SortedStarts = DiscoverA64Blocks(Code, CodeSize, BasePC, EntryPC, MaxInstructions, SpecHook);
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

  struct DeferredInlinedBLR {
    Ref InlineBlk {};
    Ref FallbackBlk {};
    uint32_t Rn {0};
    uint64_t SpecTarget {0};
    uint64_t ReturnPC {0};
    std::vector<uint32_t> LeafInsns;
  };
  std::vector<DeferredInlinedBLR> DeferredInlinedBLRs;
  uint32_t InlinedBLRCount = 0;

  struct DeferredSyscallRet {
    Ref RetBlk {};
    Ref FallbackRetBlk {};
    uint64_t ExpectedLR {0};
    uint64_t RetPC {0};
    uint64_t NextPC {0};
  };
  std::vector<DeferredSyscallRet> DeferredSyscallRets;
  uint32_t InlinedDirectBLCount = 0;

  auto MayClobberX30 = [](uint32_t LeafInsn) -> bool {
    if ((LeafInsn & 31u) == 30u) {
      return true;
    }
    return ((LeafInsn >> 27) & 7u) == 5u && ((LeafInsn >> 22) & 1u) == 1u && ((LeafInsn >> 10) & 31u) == 30u;
  };

  auto RecordLeafCodePages = [&](uint64_t Base, size_t InsnCount) {
    if (!SpecHook || !SpecHook->RecordCodePage || InsnCount == 0) {
      return;
    }
    constexpr uint64_t PageMask = ~4095ULL;
    const uint64_t StartPage = Base & PageMask;
    const uint64_t EndPage = (Base + static_cast<uint64_t>(InsnCount) * 4ULL - 1ULL) & PageMask;
    for (uint64_t Page = StartPage; Page <= EndPage; Page += 4096ULL) {
      SpecHook->RecordCodePage(SpecHook->UserData, Page);
    }
  };

  auto EmitArm64Svc = [&](IRBlockBuilder& B, uint64_t SvcPC) {
    Ref Nr = B.ReadGPR(8, OpSize::i64Bit, false);
    Emitter._StoreContextGPR(OpSize::i64Bit, Nr, CPUStateOffsets::SyscallNr);
    bool IsZeroArgLeaf = false;
    if (Nr != nullptr) {
      const auto* NrHeader = Emitter.ViewIR().GetOp<IROp_Header>(Nr);
      if (NrHeader->Op == IROps::OP_CONSTANT) {
        const uint64_t ConstNr = Emitter.ViewIR().GetOp<IROp_Constant>(Nr)->Constant;
        IsZeroArgLeaf = (ConstNr == 124 || ConstNr == 172 || ConstNr == 173 || ConstNr == 178);
      }
    }
    if (!IsZeroArgLeaf) {
      for (uint32_t A = 0; A < 6; ++A) {
        Ref Arg = B.ReadGPR(A, OpSize::i64Bit, false);
        Emitter._StoreContextGPR(OpSize::i64Bit, Arg, CPUStateOffsets::SyscallArgOffset(A));
      }
    }
    Emitter._StoreContextGPR(OpSize::i64Bit, B.Const64(SvcPC + 4), CPUStateOffsets::RIP);
    B.FlushAll();
    Emitter._Syscall();
  };

  auto TryInlinePureLeafBLR = [&](IRBlockBuilder& B, uint32_t Rn, uint64_t CallPC) -> bool {
    if (!SpecHook || !SpecHook->ReadGuestGPR || !SpecHook->ReadGuestCode || Rn >= 30 || InlinedBLRCount >= 2) {
      return false;
    }
    if (BlockMap.find(CallPC + 4) == BlockMap.end()) {
      return false;
    }
    const uint64_t SpecTarget = SpecHook->ReadGuestGPR(SpecHook->UserData, Rn);
    if (SpecTarget == 0 || (SpecTarget & 3ULL) != 0 || SpecTarget == EntryPC) {
      return false;
    }
    const int64_t Diff = static_cast<int64_t>(SpecTarget - EntryPC);
    if (Diff < -(1LL << 30) || Diff > (1LL << 30)) {
      return false;
    }

    std::vector<uint32_t> LeafInsns;
    LeafInsns.reserve(16);
    bool FoundRet = false;
    for (uint32_t I = 0; I < 16; ++I) {
      uint32_t LeafInsn = 0;
      if (!SpecHook->ReadGuestCode(SpecHook->UserData, SpecTarget + static_cast<uint64_t>(I) * 4ULL,
                                   reinterpret_cast<uint8_t*>(&LeafInsn), sizeof(LeafInsn))) {
        return false;
      }
      if (LeafInsn == 0xD65F03C0u) { // RET x30
        FoundRet = !LeafInsns.empty();
        break;
      }
      if (ClassifyA64Insn(LeafInsn, SpecTarget + static_cast<uint64_t>(I) * 4ULL).IsTerm || MayClobberX30(LeafInsn)) {
        return false;
      }
      LeafInsns.push_back(LeafInsn);
    }
    if (!FoundRet) {
      return false;
    }

    RecordLeafCodePages(SpecTarget, LeafInsns.size() + 1);

    Ref Target = B.ReadGPR(Rn, OpSize::i64Bit, true);
    B.WriteGPR(30, B.Const64(CallPC + 4), OpSize::i64Bit);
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

    Emitter._CondJump(Target, B.Const64(SpecTarget), InlineBlk.Node, FallbackBlk.Node, CondClass::EQ, OpSize::i64Bit, false);
    DeferredInlinedBLRs.push_back({InlineBlk.Node, FallbackBlk.Node, Rn, SpecTarget, CallPC + 4, std::move(LeafInsns)});
    ++InlinedBLRCount;
    return true;
  };

  auto TryInlineDirectLeafBL = [&](IRBlockBuilder& B, uint64_t Target, uint64_t CallPC) -> bool {
    if (!SpecHook || !SpecHook->ReadGuestCode || Target == EntryPC || InlinedDirectBLCount >= 4 ||
        (Target & 3ULL) != 0 || BlockMap.find(Target) != BlockMap.end() ||
        BlockMap.find(CallPC + 4) == BlockMap.end()) {
      return false;
    }
    const int64_t Diff = static_cast<int64_t>(Target - EntryPC);
    if (Diff < -(1LL << 30) || Diff > (1LL << 30)) {
      return false;
    }

    std::vector<uint32_t> LeafInsns;
    LeafInsns.reserve(16);
    std::optional<uint32_t> SvcIdx;
    bool FoundRet = false;
    for (uint32_t I = 0; I < 16; ++I) {
      uint32_t LeafInsn = 0;
      const uint64_t CurPC = Target + static_cast<uint64_t>(I) * 4ULL;
      if (!SpecHook->ReadGuestCode(SpecHook->UserData, CurPC, reinterpret_cast<uint8_t*>(&LeafInsn), sizeof(LeafInsn))) {
        return false;
      }
      if (LeafInsn == 0xD65F03C0u) { // RET x30
        FoundRet = (!LeafInsns.empty() || SvcIdx.has_value());
        break;
      }
      if (SvcIdx.has_value()) {
        // Syscall-wrapper leaf must immediately RET after SVC.
        return false;
      }
      if ((LeafInsn & 0xFFE0001Fu) == 0xD4000001u) { // SVC #imm
        SvcIdx = I;
        continue;
      }
      if (ClassifyA64Insn(LeafInsn, CurPC).IsTerm || MayClobberX30(LeafInsn)) {
        return false;
      }
      LeafInsns.push_back(LeafInsn);
    }
    if (!FoundRet) {
      return false;
    }

    const size_t TotalInsns = LeafInsns.size() + (SvcIdx.has_value() ? 2u : 1u);
    if (SvcIdx.has_value()) {
      const uint64_t SvcPC = Target + static_cast<uint64_t>(*SvcIdx) * 4ULL;
      const uint64_t RetPC = SvcPC + 4ULL;
      if (BlockMap.find(RetPC) != BlockMap.end()) {
        return false;
      }
      const int64_t RetDiff = static_cast<int64_t>(RetPC - EntryPC);
      if (RetDiff < -(1LL << 30) || RetDiff > (1LL << 30)) {
        return false;
      }
      RecordLeafCodePages(Target, TotalInsns);
      B.WriteGPR(30, B.Const64(CallPC + 4), OpSize::i64Bit);
      for (size_t I = 0; I < LeafInsns.size(); ++I) {
        const uint64_t InsnPC = Target + static_cast<uint64_t>(I) * 4ULL;
        Emitter._GuestOpcode(static_cast<uint32_t>(InsnPC - EntryPC));
        ++OutDecodedInsns;
        if (!EmitArm64NonTermInsn(Emitter, B, LeafInsns[I], InsnPC)) {
          B.EmitExit(InsnPC);
          ++InlinedDirectBLCount;
          return true;
        }
      }
      Ref SavedBlock = Emitter.GetCurrentBlock();
      Ref SavedCursor = Emitter.GetWriteCursor();
      auto RetBlk = Emitter.CreateCodeNode(false, static_cast<uint32_t>(RetDiff));
      RetBlk.first->GuestBlockBoundary = true;
      Emitter.LinkCodeBlocks(LastBlock, RetBlk.Node);
      LastBlock = RetBlk.Node;
      BlockMap[RetPC] = RetBlk.Node;
      auto FallbackRetBlk = Emitter.CreateCodeNode(false, 0);
      Emitter.LinkCodeBlocks(LastBlock, FallbackRetBlk.Node);
      LastBlock = FallbackRetBlk.Node;
      if (SavedBlock) Emitter.SetCurrentCodeBlock(SavedBlock);
      Emitter.SetWriteCursor(SavedCursor);

      Emitter._GuestOpcode(static_cast<uint32_t>(SvcPC - EntryPC));
      ++OutDecodedInsns;
      EmitArm64Svc(B, SvcPC);
      DeferredSyscallRets.push_back({RetBlk.Node, FallbackRetBlk.Node, CallPC + 4, RetPC, CallPC + 4});
      ++InlinedDirectBLCount;
      return true;
    }

    RecordLeafCodePages(Target, TotalInsns);
    B.WriteGPR(30, B.Const64(CallPC + 4), OpSize::i64Bit);
    for (size_t I = 0; I < LeafInsns.size(); ++I) {
      const uint64_t InsnPC = Target + static_cast<uint64_t>(I) * 4ULL;
      Emitter._GuestOpcode(static_cast<uint32_t>(InsnPC - EntryPC));
      ++OutDecodedInsns;
      if (!EmitArm64NonTermInsn(Emitter, B, LeafInsns[I], InsnPC)) {
        B.EmitExit(InsnPC);
        ++InlinedDirectBLCount;
        return true;
      }
    }
    B.FlushAll();
    Emitter._Jump(BlockMap[CallPC + 4]);
    ++InlinedDirectBLCount;
    return true;
  };

  // Phase 3: Emit FEXCore::IR for each discovered block
  uint64_t LastRecordedPage = EntryPC & ~4095ULL;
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
      if (SpecHook && SpecHook->RecordCodePage) {
        const uint64_t Page = PC & ~4095ULL;
        if (Page != LastRecordedPage) {
          SpecHook->RecordCodePage(SpecHook->UserData, Page);
          LastRecordedPage = Page;
        }
      }

      Emitter._GuestOpcode(static_cast<uint32_t>(PC - EntryPC));
      ++OutDecodedInsns;

      bool Handled = true;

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
        if (TryInlineDirectLeafBL(B, Target, PC)) {
          Terminated = true;
          break;
        }
        B.WriteGPR(30, B.Const64(PC + 4), OpSize::i64Bit);
        B.FlushAll();
        auto It = BlockMap.find(Target);
        auto RetIt = BlockMap.find(PC + 4);
        if (Target == EntryPC && RetIt != BlockMap.end()) {
          Emitter._ExitFunction(OpSize::i64Bit, B.Const64(Target), BranchHint::Call, B.Const64(PC + 4), RetIt->second);
        } else if (It != BlockMap.end()) {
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
      if ((Insn & 0xFFFFFC1Fu) == 0xD65F0000u) { // RET
        uint32_t Rn = (Insn >> 5) & 31u;
        Ref Target = B.ReadGPR(Rn, OpSize::i64Bit, true);
        B.EmitDynamicExit(Target, BranchHint::Return);
        Terminated = true;
        break;
      }
      if ((Insn & 0xFFFFFC1Fu) == 0xD61F0000u) { // BR
        uint32_t Rn = (Insn >> 5) & 31u;
        Ref Target = B.ReadGPR(Rn, OpSize::i64Bit, true);
        B.EmitDynamicExit(Target);
        Terminated = true;
        break;
      }
      if ((Insn & 0xFFFFFC1Fu) == 0xD63F0000u) { // BLR
        uint32_t Rn = (Insn >> 5) & 31u;
        if (TryInlinePureLeafBLR(B, Rn, PC)) {
          Terminated = true;
          break;
        }
        Ref Target = B.ReadGPR(Rn, OpSize::i64Bit, true);
        B.WriteGPR(30, B.Const64(PC + 4), OpSize::i64Bit);
        B.EmitDynamicExit(Target);
        Terminated = true;
        break;
      }
      if ((Insn & 0xFFE0001Fu) == 0xD4000001u) { // SVC #imm
        EmitArm64Svc(B, PC);
        Terminated = true;
        break;
      }
      Handled = EmitArm64NonTermInsn(Emitter, B, Insn, PC);

      if (!Handled) {
        if (PC == EntryPC && OutDecodedInsns == 1) {
          std::fprintf(stderr, "Arm64 unhandled insn 0x%08x at entry 0x%llx\n",
                       Insn, static_cast<unsigned long long>(PC));
          return false;
        }
        B.EmitExit(PC);
        Terminated = true;
        break;
      }

      PC += 4;
      if (BlockMap.count(PC)) {
        B.FlushAll();
        Emitter._Jump(BlockMap[PC]);
        Terminated = true;
      }
    }
  }

  for (const auto& Entry : DeferredInlinedBLRs) {
    Emitter.SetCurrentCodeBlock(Entry.FallbackBlk);
    {
      IRBlockBuilder B(Emitter, OpSize::i64Bit);
      B.ResetBlockCache();
      B.EmitDynamicExit(B.ReadGPR(Entry.Rn, OpSize::i64Bit, true));
    }

    Emitter.SetCurrentCodeBlock(Entry.InlineBlk);
    {
      IRBlockBuilder B(Emitter, OpSize::i64Bit);
      B.ResetBlockCache();
      bool LeafOk = true;
      for (size_t I = 0; I < Entry.LeafInsns.size(); ++I) {
        const uint64_t InsnPC = Entry.SpecTarget + static_cast<uint64_t>(I) * 4ULL;
        Emitter._GuestOpcode(static_cast<uint32_t>(InsnPC - EntryPC));
        ++OutDecodedInsns;
        if (!EmitArm64NonTermInsn(Emitter, B, Entry.LeafInsns[I], InsnPC)) {
          B.EmitExit(InsnPC);
          LeafOk = false;
          break;
        }
      }
      if (LeafOk) {
        B.FlushAll();
        Emitter._Jump(BlockMap[Entry.ReturnPC]);
      }
    }
  }

  for (const auto& Entry : DeferredSyscallRets) {
    Emitter.SetCurrentCodeBlock(Entry.FallbackRetBlk);
    {
      IRBlockBuilder B(Emitter, OpSize::i64Bit);
      B.ResetBlockCache();
      B.EmitDynamicExit(B.ReadGPR(30, OpSize::i64Bit, true), BranchHint::Return);
    }

    Emitter.SetCurrentCodeBlock(Entry.RetBlk);
    {
      IRBlockBuilder B(Emitter, OpSize::i64Bit);
      B.ResetBlockCache();
      Emitter._GuestOpcode(static_cast<uint32_t>(Entry.RetPC - EntryPC));
      ++OutDecodedInsns;
      Ref LR = B.ReadGPR(30, OpSize::i64Bit, true);
      B.FlushAll();
      Emitter._CondJump(LR, B.Const64(Entry.ExpectedLR), BlockMap[Entry.NextPC], Entry.FallbackRetBlk, CondClass::EQ,
                        OpSize::i64Bit, false);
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
