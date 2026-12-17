// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Core/GuestState.h>

#include "Interface/IR/IREmitter.h"
#include "Interface/IR/RegisterAllocationData.h"

#include <array>
#include <cstdint>

namespace FEXCore::Frontend {

// Shared per-block SSA register cache and FEXCore::IR emission helpers
// for Arm64, Arm32, RiscV64, and RiscV32 frontends.
class IRBlockBuilder {
public:
  explicit IRBlockBuilder(FEXCore::IR::IREmitter& E, FEXCore::IR::OpSize PtrSize)
    : E_(E), PtrSize_(PtrSize) {}

  void ResetBlockCache() {
    GPRCache_.fill(nullptr);
    VecCache_.fill(nullptr);
    DirtyGPRMask_ = 0;
    DirtyVecMask_ = 0;
    ZeroExt32Mask_ = 0;
  }

  FEXCore::IR::Ref Const(FEXCore::IR::OpSize Size, uint64_t Val) {
    auto C = E_._Constant(static_cast<int64_t>(Val));
    C.first->Header.Size = Size;
    return C.Node;
  }

  FEXCore::IR::Ref Const32(uint32_t Val) {
    return Const(FEXCore::IR::OpSize::i32Bit, Val);
  }

  FEXCore::IR::Ref Const64(uint64_t Val) {
    return Const(FEXCore::IR::OpSize::i64Bit, Val);
  }

  FEXCore::IR::Ref ConstPtr(uint64_t Val) {
    return Const(PtrSize_, Val);
  }

  FEXCore::IR::Ref Zero(FEXCore::IR::OpSize Size) {
    return Const(Size, 0);
  }

  FEXCore::IR::Ref ReadGPR(uint32_t Reg, FEXCore::IR::OpSize Size, bool ZeroIsZeroReg = false) {
    if (ZeroIsZeroReg && Reg == 31) {
      return Zero(Size);
    }
    FEXCore::IR::Ref Val = GPRCache_[Reg];
    if (!Val) {
      if (Reg < 16) {
        Val = E_._LoadRegister(Reg, FEXCore::IR::RegClass::GPR, PtrSize_).Node;
      } else {
        Val = E_._LoadContextGPR(PtrSize_, CPUStateOffsets::GPROffset(Reg)).Node;
      }
      GPRCache_[Reg] = Val;
    }
    if (Size != PtrSize_) {
      if (Size == FEXCore::IR::OpSize::i32Bit && PtrSize_ == FEXCore::IR::OpSize::i64Bit) {
        if ((ZeroExt32Mask_ & (1u << Reg)) != 0) {
          return Val;
        }
        return E_._Bfe(FEXCore::IR::OpSize::i32Bit, 32, 0, Val).Node;
      }
    }
    return Val;
  }

  void WriteGPR(uint32_t Reg, FEXCore::IR::Ref Val, FEXCore::IR::OpSize Size, bool ZeroIsZeroReg = false) {
    if (ZeroIsZeroReg && Reg == 31) {
      return;
    }
    if (Size == FEXCore::IR::OpSize::i32Bit && PtrSize_ == FEXCore::IR::OpSize::i64Bit) {
      const auto* Header = E_.ViewIR().GetOp<FEXCore::IR::IROp_Header>(Val);
      bool AlreadyBfe32 = false;
      if (Header->Op == FEXCore::IR::IROps::OP_BFE) {
        const auto* Bfe = E_.ViewIR().GetOp<FEXCore::IR::IROp_Bfe>(Val);
        AlreadyBfe32 = (Bfe->Width == 32 && Bfe->lsb == 0);
      }
      if (!AlreadyBfe32) {
        Val = E_._Bfe(FEXCore::IR::OpSize::i64Bit, 32, 0, Val).Node;
      }
      ZeroExt32Mask_ |= (1u << Reg);
    } else {
      ZeroExt32Mask_ &= ~(1u << Reg);
    }
    GPRCache_[Reg] = Val;
    DirtyGPRMask_ |= (1u << Reg);
  }

  FEXCore::IR::Ref ZeroExtend64(FEXCore::IR::Ref Val) {
    if (PtrSize_ == FEXCore::IR::OpSize::i32Bit) {
      return E_._Bfe(FEXCore::IR::OpSize::i64Bit, 32, 0, Val).Node;
    }
    return Val;
  }

  FEXCore::IR::Ref ReadVec(uint32_t Reg) {
    FEXCore::IR::Ref Val = VecCache_[Reg];
    if (!Val) {
      if (Reg < 16) {
        Val = E_._LoadRegister(Reg, FEXCore::IR::RegClass::FPR, FEXCore::IR::OpSize::i128Bit).Node;
      } else {
        Val = E_._LoadContextFPR(FEXCore::IR::OpSize::i128Bit, CPUStateOffsets::VecOffset(Reg)).Node;
      }
      VecCache_[Reg] = Val;
    }
    return Val;
  }

  void WriteVec(uint32_t Reg, FEXCore::IR::Ref Val) {
    VecCache_[Reg] = Val;
    DirtyVecMask_ |= (1u << Reg);
  }

  void FlushAll() {
    uint32_t GMask = DirtyGPRMask_;
    while (GMask) {
      uint32_t Reg = static_cast<uint32_t>(__builtin_ctz(GMask));
      GMask &= (GMask - 1);
      FEXCore::IR::Ref Val = GPRCache_[Reg];
      if (!Val) continue;
      if (Reg < 16) {
        auto R = E_._StoreRegister(Val, PtrSize_);
        R.first->Header.Size = PtrSize_;
        R.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, Reg).Raw;
      } else {
        E_._StoreContextGPR(PtrSize_, Val, CPUStateOffsets::GPROffset(Reg));
      }
    }
    uint32_t VMask = DirtyVecMask_;
    while (VMask) {
      uint32_t Reg = static_cast<uint32_t>(__builtin_ctz(VMask));
      VMask &= (VMask - 1);
      FEXCore::IR::Ref Val = VecCache_[Reg];
      if (!Val) continue;
      if (Reg < 16) {
        auto R = E_._StoreRegister(Val, FEXCore::IR::OpSize::i128Bit);
        R.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::FPRFixed, Reg).Raw;
      } else {
        E_._StoreContextFPR(FEXCore::IR::OpSize::i128Bit, Val, CPUStateOffsets::VecOffset(Reg));
      }
    }
    DirtyGPRMask_ = 0;
    DirtyVecMask_ = 0;
  }

  void EmitExit(uint64_t TargetPC) {
    FlushAll();
    auto TargetNode = E_._Constant(static_cast<int64_t>(TargetPC));
    TargetNode.first->Header.Size = FEXCore::IR::OpSize::i64Bit;
    E_._ExitFunction(FEXCore::IR::OpSize::i64Bit, TargetNode.Node, FEXCore::IR::BranchHint::None, E_.Invalid(), E_.Invalid());
  }

  void EmitDynamicExit(FEXCore::IR::Ref TargetNode,
                       FEXCore::IR::BranchHint Hint = FEXCore::IR::BranchHint::None) {
    FlushAll();
    auto* H = E_.ViewIR().GetOp<FEXCore::IR::IROp_Header>(TargetNode);
    if (H->Size != FEXCore::IR::OpSize::i64Bit) {
      TargetNode = E_._Bfe(FEXCore::IR::OpSize::i64Bit, 32, 0, TargetNode).Node;
    }
    E_._ExitFunction(FEXCore::IR::OpSize::i64Bit, TargetNode, Hint, E_.Invalid(), E_.Invalid());
  }

  FEXCore::IR::IREmitter& E() { return E_; }
  FEXCore::IR::OpSize PtrSize() const { return PtrSize_; }

private:
  FEXCore::IR::IREmitter& E_;
  FEXCore::IR::OpSize PtrSize_;
  std::array<FEXCore::IR::Ref, 32> GPRCache_ {};
  std::array<FEXCore::IR::Ref, 32> VecCache_ {};
  uint32_t DirtyGPRMask_ {0};
  uint32_t DirtyVecMask_ {0};
  uint32_t ZeroExt32Mask_ {0};
};

} // namespace FEXCore::Frontend
