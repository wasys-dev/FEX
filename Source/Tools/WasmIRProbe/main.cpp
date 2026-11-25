// SPDX-License-Identifier: MIT
#include "Common/HostFeatures.h"
#include "ELFInput.h"
#include "ELFProcessStack.h"

#include "Interface/Context/Context.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/LookupCache.h"
#include "Interface/Core/OpcodeDispatcher.h"
#include "Interface/Core/JIT/IRCompiler.h"
#include "Interface/IR/IntrusiveIRList.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/RegisterAllocationData.h"

#include <CodeEmitter/Wasm/Emitter.h>

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Core/X86Enums.h>

#include <FEXWasm/Passes.h>
#include <FEXWasm/CPUFeatures.h>
#include <FEXWasm/ProcessorInfo.h>
#include <FEXWasm/Random.h>
#include "Tools/WasmIRProbe/SoftFloatIntegerProbe.h"
#include "Tools/WasmIRProbe/GuestMemoryProbe.h"
#include "Tools/WasmIRProbe/SoftFloatQuery.h"
#include "Tools/WasmIRProbe/SSEFloatQuery.h"
#include "Tools/WasmIRProbe/SSEFMAProbe.h"
#include "Tools/WasmIRProbe/SSEHalfQuery.h"
#include <FEXWasm/CPUFeatures.h>
#include <FEXWasm/ProcessorInfo.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

#if !defined(ARCHITECTURE_wasm64)
namespace FEX {
// The native probe links the Wasm runtime's feature adapter while compiling
// with host architecture definitions. The public declaration is Wasm-gated.
void ApplyWasmHostFeatures(FEXCore::HostFeatures& HostFeatures);
} // namespace FEX
#endif

namespace {
constexpr size_t GuestCodeRangeSize = 4096;
constexpr uint64_t GuestSyscallNumber = 39;
constexpr uint32_t GuestDataOffset = 0x2000;
constexpr uint32_t GuestMemoryValue = 0x12345678;
constexpr size_t GuestSyscallOffset = 18;

void ThrowAndAbort(const char* Message) {
  std::fprintf(stderr, "FEX throw: %s\n", Message);
  std::fflush(stderr);
  std::abort();
}

void PrintFEXMessage(LogMan::DebugLevels Level, const char* Message) {
  std::fprintf(stderr, "FEX %s: %s\n", LogMan::DebugLevelStr(Level), Message);
}

class ProbeSignalDelegator final : public FEXCore::SignalDelegator {};

class ProbeSyscallHandler final : public FEXCore::HLE::SyscallHandler {
public:
  ProbeSyscallHandler(uint64_t CodeBase, uint64_t CodeSize)
    : CodeRanges {{CodeBase, CodeSize}} {}

  explicit ProbeSyscallHandler(const std::vector<std::pair<uint64_t, uint64_t>>& CodeRanges)
    : CodeRanges {CodeRanges} {}

  void HandleSyscall(FEXCore::Core::CpuStateFrame*) override {
    std::fputs("WasmIRProbe does not execute HLE syscalls\n", stderr);
    std::abort();
  }

  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t Address) override {
    for (const auto& [CodeBase, CodeSize] : CodeRanges) {
      if (Address >= CodeBase && Address - CodeBase < CodeSize) {
        return {CodeBase, CodeSize, false};
      }
    }
    return {0, 0, false};
  }

  std::optional<FEXCore::ExecutableFileSectionInfo>
  LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return std::nullopt;
  }

private:
  std::vector<std::pair<uint64_t, uint64_t>> CodeRanges;
};

std::optional<FEXCore::CPU::WasmSystemImports> AddSystemImports(CodeEmitter::ModuleBuilder& Builder,
                                                                const FEXCore::IR::IRListView& IR,
                                                                uint64_t MemoryPages) {
  using namespace CodeEmitter;

  if (!Builder.ImportSharedMemory64("env", "memory", MemoryPages, MemoryPages)) {
    std::fprintf(stderr, "failed to define imported memory64\n");
    return std::nullopt;
  }

  bool NeedsCPUID = false;
  bool NeedsXGetBV = false;
  bool NeedsCycleCounter = false;
  bool NeedsProcessorID = false;
  bool NeedsRandom = false;
  bool NeedsInvalidateCode = false;
  bool NeedsValidateCodeBytes = false;
  bool NeedsSoftFloatUnary = false;
  bool NeedsSoftFloatBinary = false;
  bool NeedsSoftFloatConvert = false;
  bool NeedsSoftFloatToInteger = false;
  bool NeedsSSEFloat32 = false;
  bool NeedsSSEFloat64 = false;
  for (auto [BlockNode, BlockHeader] : IR.GetBlocks()) {
    (void)BlockHeader;
    for (auto [CodeNode, Op] : IR.GetCode(BlockNode)) {
      (void)CodeNode;
      NeedsCPUID |= Op->Op == FEXCore::IR::IROps::OP_CPUID;
      NeedsXGetBV |= Op->Op == FEXCore::IR::IROps::OP_XGETBV;
      NeedsCycleCounter |= Op->Op == FEXCore::IR::IROps::OP_CYCLECOUNTER;
      NeedsProcessorID |= Op->Op == FEXCore::IR::IROps::OP_PROCESSORID;
      NeedsRandom |= Op->Op == FEXCore::IR::IROps::OP_RDRAND;
      NeedsInvalidateCode |= Op->Op == FEXCore::IR::IROps::OP_THREADREMOVECODEENTRY;
      NeedsValidateCodeBytes |= Op->Op == FEXCore::IR::IROps::OP_VALIDATECODEBYTES;
      const bool SSEArithmetic = Op->Op == FEXCore::IR::IROps::OP_VFADDV ||
                                (Op->Op == FEXCore::IR::IROps::OP_VFADDP && Op->Size == FEXCore::IR::OpSize::i128Bit) ||
                                Op->Op == FEXCore::IR::IROps::OP_VFADD || Op->Op == FEXCore::IR::IROps::OP_VFSUB ||
                                    Op->Op == FEXCore::IR::IROps::OP_VFMUL || Op->Op == FEXCore::IR::IROps::OP_VFDIV ||
                                    Op->Op == FEXCore::IR::IROps::OP_VFSQRT ||
                                    Op->Op == FEXCore::IR::IROps::OP_VFADDSCALARINSERT ||
                                    Op->Op == FEXCore::IR::IROps::OP_VFSUBSCALARINSERT ||
                                    Op->Op == FEXCore::IR::IROps::OP_VFMULSCALARINSERT ||
                                    Op->Op == FEXCore::IR::IROps::OP_VFDIVSCALARINSERT ||
                                    Op->Op == FEXCore::IR::IROps::OP_VFSQRTSCALARINSERT;
      NeedsSSEFloat32 |= SSEArithmetic && Op->ElementSize == FEXCore::IR::OpSize::i32Bit;
      NeedsSSEFloat64 |= SSEArithmetic && Op->ElementSize == FEXCore::IR::OpSize::i64Bit;
      NeedsSoftFloatUnary |=
        Op->Op == FEXCore::IR::IROps::OP_F80SQRT || Op->Op == FEXCore::IR::IROps::OP_F80ROUND ||
        Op->Op == FEXCore::IR::IROps::OP_F80XTRACT_EXP || Op->Op == FEXCore::IR::IROps::OP_F80XTRACT_SIG ||
        Op->Op == FEXCore::IR::IROps::OP_F80F2XM1 || Op->Op == FEXCore::IR::IROps::OP_F80SIN || Op->Op == FEXCore::IR::IROps::OP_F80COS ||
        Op->Op == FEXCore::IR::IROps::OP_F80TAN || Op->Op == FEXCore::IR::IROps::OP_F80BCDLOAD ||
        Op->Op == FEXCore::IR::IROps::OP_F80BCDSTORE || Op->Op == FEXCore::IR::IROps::OP_F64SIN || Op->Op == FEXCore::IR::IROps::OP_F64COS ||
        Op->Op == FEXCore::IR::IROps::OP_F64TAN || Op->Op == FEXCore::IR::IROps::OP_F64F2XM1 || Op->Op == FEXCore::IR::IROps::OP_F64SINCOS;
      NeedsSoftFloatBinary |=
        Op->Op == FEXCore::IR::IROps::OP_F80ADD || Op->Op == FEXCore::IR::IROps::OP_F80SUB || Op->Op == FEXCore::IR::IROps::OP_F80MUL ||
        Op->Op == FEXCore::IR::IROps::OP_F80DIV || Op->Op == FEXCore::IR::IROps::OP_F80ATAN || Op->Op == FEXCore::IR::IROps::OP_F80FPREM ||
        Op->Op == FEXCore::IR::IROps::OP_F80FPREM1 || Op->Op == FEXCore::IR::IROps::OP_F80SCALE ||
        Op->Op == FEXCore::IR::IROps::OP_F80FYL2X || Op->Op == FEXCore::IR::IROps::OP_F80FYL2XP1 ||
        Op->Op == FEXCore::IR::IROps::OP_F64ATAN || Op->Op == FEXCore::IR::IROps::OP_F64FPREM || Op->Op == FEXCore::IR::IROps::OP_F64FPREM1 ||
        Op->Op == FEXCore::IR::IROps::OP_F64SCALE || Op->Op == FEXCore::IR::IROps::OP_F64FYL2X || Op->Op == FEXCore::IR::IROps::OP_F64FYL2XP1;
      NeedsSoftFloatConvert |= Op->Op == FEXCore::IR::IROps::OP_F80CVT || Op->Op == FEXCore::IR::IROps::OP_F80CVTTO;
      NeedsSoftFloatConvert |= Op->Op == FEXCore::IR::IROps::OP_FLOAT_FTOF &&
                               !IR.GetOp<FEXCore::IR::IROp_Float_FToF>(CodeNode)->SSEInstruction;
      NeedsSoftFloatToInteger |= Op->Op == FEXCore::IR::IROps::OP_F80CVTINT;

      const bool X87FloatToInteger =
        (Op->Op == FEXCore::IR::IROps::OP_FLOAT_TOGPR_S && !IR.GetOp<FEXCore::IR::IROp_Float_ToGPR_S>(CodeNode)->SSEInstruction) ||
        (Op->Op == FEXCore::IR::IROps::OP_FLOAT_TOGPR_ZS && !IR.GetOp<FEXCore::IR::IROp_Float_ToGPR_ZS>(CodeNode)->SSEInstruction);
      NeedsSoftFloatConvert |= X87FloatToInteger;
      NeedsSoftFloatToInteger |= X87FloatToInteger;
    }
  }

  const auto GuestMemoryScalars = FEXCore::CPU::Wasm64::Probe::ImportGuestMemoryProbeScalars(
    Builder, FEXCore::CPU::Wasm64::Probe::NeedsGuestMemoryImports(IR));
  if (!GuestMemoryScalars) return std::nullopt;

  FEXCore::CPU::WasmSystemImports Imports;
  if (NeedsValidateCodeBytes) {
    const FunctionType ValidateCodeBytesType {
      {ValType::I64, ValType::I64, ValType::I64, ValType::I64, ValType::I32},
      {ValType::I64},
    };
    const uint32_t ValidateCodeBytesTypeIndex = Builder.GetOrAddType(ValidateCodeBytesType);
    const auto ValidateCodeBytesImport = Builder.TryImportFunction("env", "FEXWasmValidateCodeBytes", ValidateCodeBytesTypeIndex);
    if (!ValidateCodeBytesImport) {
      std::fprintf(stderr, "failed to import FEXWasmValidateCodeBytes\n");
      return std::nullopt;
    }
    Imports.ValidateCodeBytes = *ValidateCodeBytesImport;
  }

  const auto SSEImports = FEXCore::CPU::Wasm64::Probe::ImportSSEFloatScalars(Builder, NeedsSSEFloat32, NeedsSSEFloat64);
  if (!SSEImports) return {};
  const auto FMAImports = FEXCore::CPU::Wasm64::Probe::ImportSSEFMAProbeScalars(
    Builder, FEXCore::CPU::Wasm64::Probe::NeedsSSEFMAImports(IR, FEXCore::IR::OpSize::i32Bit),
    FEXCore::CPU::Wasm64::Probe::NeedsSSEFMAImports(IR, FEXCore::IR::OpSize::i64Bit));
  if (!FMAImports) return std::nullopt;
  const auto HalfImports =
    FEXCore::CPU::Wasm64::Probe::ImportSSEHalfScalars(Builder, FEXCore::CPU::Wasm64::Probe::NeedsSSEHalfImports(IR));
  if (!HalfImports) return std::nullopt;
  std::optional<uint32_t> RandomValueImport;
  std::optional<uint32_t> RandomValidImport;
  const auto SoftFloatImports =
    FEXCore::CPU::Wasm64::Probe::ImportSoftFloatProbeScalars(Builder, NeedsSoftFloatBinary, NeedsSoftFloatConvert, NeedsSoftFloatUnary);
  if (!SoftFloatImports) return std::nullopt;
  const auto SoftFloatIntegerImports = FEXCore::CPU::Wasm64::Probe::ImportSoftFloatIntegerProbeScalars(Builder, NeedsSoftFloatToInteger);
  if (!SoftFloatIntegerImports) {
    return std::nullopt;
  }
  if (NeedsInvalidateCode) {
    const FunctionType InvalidateCodeType {{ValType::I64, ValType::I64}, {}};
    const uint32_t InvalidateCodeTypeIndex = Builder.GetOrAddType(InvalidateCodeType);
    const auto InvalidateCodeImport = Builder.TryImportFunction("env", "FEXWasmInvalidateCode", InvalidateCodeTypeIndex);
    if (!InvalidateCodeImport) {
      std::fprintf(stderr, "failed to import FEXWasmInvalidateCode\n");
      return std::nullopt;
    }
    Imports.InvalidateCode = *InvalidateCodeImport;
  }
  if (NeedsXGetBV) {
    const FunctionType XGetBVType {
      {ValType::I64, ValType::I64},
      {ValType::I64},
    };
    const uint32_t XGetBVTypeIndex = Builder.GetOrAddType(XGetBVType);
    const auto XGetBVImport = Builder.TryImportFunction("env", "FEXWasmXGetBV", XGetBVTypeIndex);
    if (!XGetBVImport) {
      std::fprintf(stderr, "failed to import scalar FEXWasmXGetBV\n");
      return std::nullopt;
    }
    Imports.XGetBV = *XGetBVImport;
  }

  if (NeedsCycleCounter) {
    const FunctionType CycleCounterType {{ValType::I64}, {ValType::I64}};
    const uint32_t CycleCounterTypeIndex = Builder.GetOrAddType(CycleCounterType);
    const auto CycleCounterImport = Builder.TryImportFunction("env", "FEXWasmCycleCounter", CycleCounterTypeIndex);
    if (!CycleCounterImport) {
      std::fprintf(stderr, "failed to import scalar FEXWasmCycleCounter\n");
      return std::nullopt;
    }
    Imports.CycleCounter = *CycleCounterImport;
  }

  if (NeedsProcessorID) {
    const FunctionType ProcessorIDType {{ValType::I64}, {ValType::I64}};
    const uint32_t ProcessorIDTypeIndex = Builder.GetOrAddType(ProcessorIDType);
    const auto ProcessorIDImport = Builder.TryImportFunction("env", "FEXWasmProcessorID", ProcessorIDTypeIndex);
    if (!ProcessorIDImport) {
      std::fprintf(stderr, "failed to import scalar FEXWasmProcessorID\n");
      return std::nullopt;
    }
    Imports.ProcessorID = *ProcessorIDImport;
  }

  if (NeedsRandom) {
    const FunctionType RandomScalarType {{ValType::I64, ValType::I64}, {ValType::I64}};
    const uint32_t RandomScalarTypeIndex = Builder.GetOrAddType(RandomScalarType);
    const auto ValueImport = Builder.TryImportFunction("env", "FEXWasmRandomValue", RandomScalarTypeIndex);
    const auto ValidImport = Builder.TryImportFunction("env", "FEXWasmRandomValid", RandomScalarTypeIndex);
    if (!ValueImport || !ValidImport) {
      std::fprintf(stderr, "failed to import scalar FEXWasmRandom value/valid getters\n");
      return std::nullopt;
    }
    RandomValueImport = *ValueImport;
    RandomValidImport = *ValidImport;
  }

  if (NeedsCPUID) {
    const FunctionType ScalarCPUIDType {
      {ValType::I64, ValType::I64, ValType::I64},
      {ValType::I64},
    };
    const uint32_t ScalarCPUIDTypeIndex = Builder.GetOrAddType(ScalarCPUIDType);
    const char* const LaneImports[] {
      "FEXWasmCPUID_EAX",
      "FEXWasmCPUID_EBX",
      "FEXWasmCPUID_ECX",
      "FEXWasmCPUID_EDX",
    };
    std::array<uint32_t, 4> LaneImportIndices {};
    for (uint32_t Lane = 0; Lane < LaneImportIndices.size(); ++Lane) {
      const auto Import = Builder.TryImportFunction("env", LaneImports[Lane], ScalarCPUIDTypeIndex);
      if (!Import) {
        std::fprintf(stderr, "failed to import scalar CPUID lane %s\n", LaneImports[Lane]);
        return std::nullopt;
      }
      LaneImportIndices[Lane] = *Import;
    }

    // Node cannot supply a v128 return from a JavaScript import. Keep the
    // production lowering's (frame, function, leaf) -> v128 call shape by
    // adapting four scalar imports inside Wasm. Each scalar lane import queries
    // the same real FEX Context result; run-elf.mjs caches that query by
    // (function, leaf).
    const FunctionType CPUIDAdapterType {
      {ValType::I64, ValType::I64, ValType::I64},
      {ValType::V128},
    };
    const uint32_t CPUIDAdapterTypeIndex = Builder.GetOrAddType(CPUIDAdapterType);
    const uint32_t CPUIDAdapter = Builder.AddFunction(CPUIDAdapterTypeIndex);
    FunctionEmitter CPUIDEmitter {{ValType::I64, ValType::I64, ValType::I64}};
    CPUIDEmitter.V128Const(std::array<uint8_t, 16> {});
    for (uint8_t Lane = 0; Lane < LaneImportIndices.size(); ++Lane) {
      CPUIDEmitter.LocalGet(0);
      CPUIDEmitter.LocalGet(1);
      CPUIDEmitter.I32WrapI64();
      CPUIDEmitter.I64ExtendI32U();
      CPUIDEmitter.LocalGet(2);
      CPUIDEmitter.I32WrapI64();
      CPUIDEmitter.I64ExtendI32U();
      CPUIDEmitter.Call(LaneImportIndices[Lane]);
      CPUIDEmitter.I32WrapI64();
      if (!CPUIDEmitter.I32x4ReplaceLane(Lane)) {
        std::fprintf(stderr, "failed to emit CPUID result lane %u\n", Lane);
        return std::nullopt;
      }
    }
    CPUIDEmitter.Return();
    if (!Builder.SetCodeBody(CPUIDAdapter, CPUIDEmitter.Finish())) {
      std::fprintf(stderr, "failed to install typed CPUID adapter body\n");
      return std::nullopt;
    }
    Imports.CPUID = CPUIDAdapter;
  }

  // All scalar imports must be registered before adding any adapters:
  // WebAssembly function imports occupy the initial function index range.
  if (NeedsRandom) {
    if (!RandomValueImport || !RandomValidImport) {
      std::fprintf(stderr, "RDRAND adapter is missing a scalar getter import\n");
      return std::nullopt;
    }

    // Node's JavaScript import ABI cannot return v128. Keep the production
    // (frame, reseed) -> v128 signature by assembling one atomic value/valid
    // query from the two scalar getters inside Wasm.
    const FunctionType RandomAdapterType {{ValType::I64, ValType::I64}, {ValType::V128}};
    const uint32_t RandomAdapterTypeIndex = Builder.GetOrAddType(RandomAdapterType);
    const uint32_t RandomAdapter = Builder.AddFunction(RandomAdapterTypeIndex);
    FunctionEmitter RandomEmitter {{ValType::I64, ValType::I64}};
    RandomEmitter.V128Const(std::array<uint8_t, 16> {});
    RandomEmitter.LocalGet(0);
    RandomEmitter.LocalGet(1);
    RandomEmitter.Call(*RandomValueImport);
    if (!RandomEmitter.I64x2ReplaceLane(0)) {
      std::fprintf(stderr, "failed to emit RDRAND value result lane\n");
      return std::nullopt;
    }
    RandomEmitter.LocalGet(0);
    RandomEmitter.LocalGet(1);
    RandomEmitter.Call(*RandomValidImport);
    if (!RandomEmitter.I64x2ReplaceLane(1)) {
      std::fprintf(stderr, "failed to emit RDRAND valid result lane\n");
      return std::nullopt;
    }
    RandomEmitter.Return();
    if (!Builder.SetCodeBody(RandomAdapter, RandomEmitter.Finish())) {
      std::fprintf(stderr, "failed to install typed RDRAND adapter body\n");
      return std::nullopt;
    }
    Imports.Random = RandomAdapter;
  }

  if (!FEXCore::CPU::Wasm64::Probe::DefineSoftFloatProbeAdapters(Builder, *SoftFloatImports, Imports)) return std::nullopt;
  if (!FEXCore::CPU::Wasm64::Probe::DefineGuestMemoryProbeAdapters(Builder, *GuestMemoryScalars, Imports)) return std::nullopt;
  if (!FEXCore::CPU::Wasm64::Probe::DefineSSEFloatAdapters(Builder, *SSEImports, Imports)) return {};
  if (!FEXCore::CPU::Wasm64::Probe::DefineSSEFMAProbeAdapters(Builder, *FMAImports, Imports)) return std::nullopt;
  if (!FEXCore::CPU::Wasm64::Probe::DefineSSEHalfAdapter(Builder, *HalfImports, Imports)) return std::nullopt;
  if (!FEXCore::CPU::Wasm64::Probe::DefineSoftFloatIntegerProbeAdapters(Builder, *SoftFloatIntegerImports, Imports)) {
    return std::nullopt;
  }
  return Imports;
}

bool WriteModule(CodeEmitter::ModuleBuilder& Builder, const std::string& Path,
                 const FEXCore::CPU::Wasm64IRCompileResult& Compilation) {
  using namespace CodeEmitter;

  const uint32_t Type = Builder.GetOrAddType(BlockABIType());
  const uint32_t Function = Builder.AddFunction(Type);
  if (!Builder.ExportFunction(Function, WasmName{"run"})) {
    std::fprintf(stderr, "failed to export block function\n");
    return false;
  }

  const WasmFunctionBody Body {Compilation.FunctionBody.data(), Compilation.FunctionBody.size()};
  if (!Builder.SetCodeBody(Function, Body)) {
    std::fprintf(stderr, "failed to install compiled block body\n");
    return false;
  }

  const auto Module = Builder.Finalize();
  std::ofstream Out {Path, std::ios::binary};
  Out.write(reinterpret_cast<const char*>(Module.data()), static_cast<std::streamsize>(Module.size()));
  return Out.good();
}

bool CompileContextPair256Probe(FEXCore::Context::ContextImpl* Impl, FEXCore::Core::InternalThreadState* Thread,
                               const std::string& Prefix) {
  using namespace FEXCore;
  using namespace FEXCore::IR;

  constexpr uint64_t GuestEntry = 0x1000;
  constexpr uint64_t ReturnRIP = GuestEntry + 0x10;
  constexpr uint64_t StatePointer = 0x1000;
  constexpr size_t FrameSize = sizeof(Core::CpuStateFrame);
  constexpr uint32_t Source256First = offsetof(Core::CPUState, avx_high);
  constexpr uint32_t Source256Second = Source256First + 64;
  constexpr uint32_t Destination256First = Source256First + 128;
  constexpr uint32_t Destination256Second = Source256First + 192;
  constexpr uint32_t Source128 = offsetof(Core::CPUState, mm[0][0]);
  constexpr uint32_t Destination128 = Source128 + 16;
  constexpr uint32_t SpillDestination = Source128 + 64;
  constexpr uint32_t SpillValueCount = CPU::Wasm64AllocatedGPRCount + 1;
  constexpr uint32_t SpillSourceBase = offsetof(Core::CPUState, es_idx);
  constexpr uint64_t SpillValueBase = 0x120000;

  if (StatePointer + FrameSize > 64 * 1024 || Destination256Second + 64 > sizeof(Core::CPUState) ||
      Destination128 + 16 > sizeof(Core::CPUState) || SpillDestination + sizeof(uint64_t) > sizeof(Core::CPUState) ||
      SpillSourceBase + SpillValueCount * sizeof(uint64_t) > sizeof(Core::CPUState)) {
    std::fprintf(stderr, "synthetic context-pair layout does not fit its probe memory/state ranges\n");
    return false;
  }

  IR::OpDispatchBuilder Emitter {Impl, Thread};
  Emitter.ResetWorkingList();
  auto IRHeader = Emitter._IRHeader(Emitter.Invalid(), GuestEntry, 0, 0, 0);
  auto Block = Emitter.CreateCodeNode(true, 0);
  IRHeader.first->Blocks = Emitter.WrapNode(Block);
  Emitter.SetCurrentCodeBlock(Block);

  auto FirstLow = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  auto FirstHigh = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  Emitter._LoadContextPair(OpSize::i256Bit, RegClass::FPR, Source256First, FirstLow.Node, FirstHigh.Node);

  auto SecondLow = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  auto SecondHigh = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  Emitter._LoadContextPair(OpSize::i256Bit, RegClass::FPR, Source256Second, SecondLow.Node, SecondHigh.Node);

  // Store in reverse order while all four loaded values are live. This checks
  // that the paired high locals follow each physical FPR independently.
  Emitter._StoreContextPair(OpSize::i256Bit, RegClass::FPR, SecondLow.Node, SecondHigh.Node, Destination256Second);
  Emitter._StoreContextPair(OpSize::i256Bit, RegClass::FPR, FirstLow.Node, FirstHigh.Node, Destination256First);

  auto LegacyLow = Emitter._AllocateFPR(OpSize::i128Bit, OpSize::i128Bit);
  auto LegacyHigh = Emitter._AllocateFPR(OpSize::i128Bit, OpSize::i128Bit);
  Emitter._LoadContextPair(OpSize::i128Bit, RegClass::FPR, Source128, LegacyLow.Node, LegacyHigh.Node);
  Emitter._StoreContextPair(OpSize::i128Bit, RegClass::FPR, LegacyLow.Node, LegacyHigh.Node, Destination128);

  // Keep more virtual GPR values live than the Wasm backend allocates. The
  // generated spill locals are appended after the new high-half locals.
  std::vector<IR::Ref> SpillValues;
  SpillValues.reserve(SpillValueCount);
  for (uint32_t Index = 0; Index < SpillValueCount; ++Index) {
    SpillValues.push_back(Emitter._LoadContextGPR(OpSize::i64Bit, SpillSourceBase + Index * sizeof(uint64_t)).Node);
  }
  for (const auto& Value : SpillValues) {
    Emitter._StoreContextGPR(OpSize::i64Bit, Value, SpillDestination);
  }
  Emitter._ExitFunction(OpSize::i64Bit, Emitter.Constant(static_cast<int64_t>(ReturnRIP)), BranchHint::None, Emitter.Invalid(),
                        Emitter.Invalid());

  Thread->PassManager->Run(&Emitter);
  const IRListView IR = Emitter.ViewIR();
  if (!IR.PostRA() || IR.GetHeader()->BlockCount != 1) {
    std::fprintf(stderr, "synthetic context-pair IR did not reach postRA state\n");
    return false;
  }

  std::array<uint8_t, 4> LiveFPRs {};
  size_t LiveFPRCount = 0;
  size_t SpillOpCount = 0;
  size_t FillOpCount = 0;
  size_t PairLoad256Count = 0;
  for (auto [BlockNode, BlockHeader] : IR.GetBlocks()) {
    (void)BlockHeader;
    for (auto [CodeNode, Op] : IR.GetCode(BlockNode)) {
      if (Op->Op == IROps::OP_LOADCONTEXTPAIR && Op->Size == OpSize::i256Bit) {
        ++PairLoad256Count;
        const auto* Pair = IR.GetOp<IROp_LoadContextPair>(CodeNode);
        for (const OrderedNodeWrapper Output : {Pair->OutValue1, Pair->OutValue2}) {
          if (!Output.IsImmediate() || LiveFPRCount >= LiveFPRs.size()) {
            std::fprintf(stderr, "synthetic i256 context-pair output was not assigned to a physical FPR\n");
            return false;
          }
          const PhysicalRegister Register {Output};
          if (Register.AsRegClass() != RegClass::FPR) {
            std::fprintf(stderr, "synthetic i256 context-pair output has a non-FPR allocation\n");
            return false;
          }
          LiveFPRs[LiveFPRCount++] = Register.Reg;
        }
      } else if (Op->Op == IROps::OP_SPILLREGISTER) {
        ++SpillOpCount;
      } else if (Op->Op == IROps::OP_FILLREGISTER) {
        ++FillOpCount;
      }
    }
  }
  if (PairLoad256Count != 2 || LiveFPRCount != LiveFPRs.size() || SpillOpCount == 0 || FillOpCount == 0) {
    std::fprintf(stderr, "synthetic context-pair probe missed 256-bit pairs, simultaneous FPRs, or spill/fill lowering\n");
    return false;
  }
  for (size_t Left = 0; Left < LiveFPRs.size(); ++Left) {
    for (size_t Right = Left + 1; Right < LiveFPRs.size(); ++Right) {
      if (LiveFPRs[Left] == LiveFPRs[Right]) {
        std::fprintf(stderr, "simultaneously live i256 context-pair outputs share one physical FPR\n");
        return false;
      }
    }
  }

  CodeEmitter::ModuleBuilder Builder;
  const auto SystemImports = AddSystemImports(Builder, IR, 1);
  if (!SystemImports) {
    return false;
  }
  const auto Compilation = CPU::CompileWasm64IR(IR, GuestEntry, false, std::nullopt, *SystemImports);
  if (!WriteModule(Builder, Prefix + ".wasm", Compilation)) {
    std::fprintf(stderr, "could not write synthetic context-pair module\n");
    return false;
  }

  std::ofstream Manifest {Prefix + ".json"};
  Manifest << "{\n"
           << "  \"kind\": \"synthetic-context-pair-256\",\n"
           << "  \"frame_size\": " << FrameSize << ",\n"
           << "  \"state_pointer\": " << StatePointer << ",\n"
           << "  \"guest_entry\": \"0x" << std::hex << GuestEntry << "\",\n"
           << "  \"return_rip\": \"0x" << ReturnRIP << "\",\n"
           << "  \"rip_offset\": " << std::dec << offsetof(Core::CpuStateFrame, State.rip) << ",\n"
           << "  \"dispatch_budget_offset\": " << offsetof(Core::CpuStateFrame, CooperativeDispatchBudget) << ",\n"
           << "  \"source256_first\": " << Source256First << ",\n"
           << "  \"source256_second\": " << Source256Second << ",\n"
           << "  \"destination256_first\": " << Destination256First << ",\n"
           << "  \"destination256_second\": " << Destination256Second << ",\n"
           << "  \"source128\": " << Source128 << ",\n"
           << "  \"destination128\": " << Destination128 << ",\n"
           << "  \"spill_destination\": " << SpillDestination << ",\n"
           << "  \"spill_source_base\": " << SpillSourceBase << ",\n"
           << "  \"spill_source_stride\": " << sizeof(uint64_t) << ",\n"
           << "  \"spill_value_count\": " << SpillValueCount << ",\n"
           << "  \"spill_value_base\": \"0x" << std::hex << SpillValueBase << "\",\n"
           << "  \"spill_value_stride\": \"0x101\",\n"
           << "  \"spill_value\": \"0x" << std::hex << (SpillValueBase + (uint64_t {SpillValueCount - 1} * 0x101)) << "\",\n"
           << "  \"live_fpr_count\": " << std::dec << LiveFPRCount << ",\n"
           << "  \"spill_op_count\": " << SpillOpCount << ",\n"
           << "  \"fill_op_count\": " << FillOpCount << "\n"
           << "}\n";
  return Manifest.good();
}

bool CompileVectorMemoryElement256Probe(FEXCore::Context::ContextImpl* Impl, FEXCore::Core::InternalThreadState* Thread,
                                        const std::string& Prefix, bool FaultCase) {
  using namespace FEXCore;
  using namespace FEXCore::IR;

  constexpr uint64_t GuestEntry = 0x1000;
  constexpr uint64_t ReturnRIP = GuestEntry + 0x10;
  constexpr uint64_t StatePointer = 0x1000;
  constexpr uint64_t GuestInputBase = 0x4000;
  constexpr uint64_t GuestStoreBase = 0x5000;
  constexpr size_t FrameSize = sizeof(Core::CpuStateFrame);
  constexpr uint32_t Source256 = offsetof(Core::CPUState, avx_high);
  constexpr uint32_t Destination256 = Source256 + 64;
  constexpr uint32_t ContextIndex = offsetof(Core::CPUState, es_idx);
  constexpr uint32_t FaultAddress = 64 * 1024;

  if (StatePointer + FrameSize > 64 * 1024 || Destination256 + 64 > sizeof(Core::CPUState)) {
    std::fprintf(stderr, "synthetic vector-element layout does not fit its probe memory/state ranges\n");
    return false;
  }

  IR::OpDispatchBuilder Emitter {Impl, Thread};
  Emitter.ResetWorkingList();
  auto IRHeader = Emitter._IRHeader(Emitter.Invalid(), GuestEntry, 0, 0, 0);
  auto Block = Emitter.CreateCodeNode(true, 0);
  IRHeader.first->Blocks = Emitter.WrapNode(Block);
  Emitter.SetCurrentCodeBlock(Block);

  auto First = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  auto Second = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  Emitter._LoadContextPair(OpSize::i256Bit, RegClass::FPR, Source256, First.Node, Second.Node);

  const auto FirstAddress = Emitter.Constant(static_cast<int64_t>(GuestInputBase));
  auto FirstLowBoundary = Emitter._VLoadVectorElement(OpSize::i256Bit, OpSize::i16Bit, First.Node, 7, FirstAddress);
  auto FirstHighBoundary = Emitter._VLoadVectorElement(OpSize::i256Bit, OpSize::i16Bit, FirstLowBoundary.Node, 8,
                                                        Emitter.Constant(static_cast<int64_t>(GuestInputBase + 2)));
  auto FirstHighDword = Emitter._WasmVLoadVectorElement(OpSize::i256Bit, OpSize::i32Bit, FirstHighBoundary.Node, 5,
                                                         Emitter.Constant(static_cast<int64_t>(GuestInputBase + 4)));
  auto FirstHighLastWord = Emitter._WasmVLoadVectorElement(OpSize::i256Bit, OpSize::i16Bit, FirstHighDword.Node, 15,
                                                           Emitter.Constant(static_cast<int64_t>(GuestInputBase + 8)));
  auto ContextLane = Emitter._WasmVLoadContextElement(OpSize::i256Bit, OpSize::i16Bit, FirstHighLastWord.Node, 14,
                                                       Emitter.Constant(ContextIndex), 1);
  if (FaultCase) {
    // This result is intentionally dead. The Wasm-only IR op must retain the
    // guest read and report its fault before the later stores/context commit.
    Emitter._WasmVLoadVectorElement(OpSize::i256Bit, OpSize::i16Bit, ContextLane.Node, 8,
                                   Emitter.Constant(static_cast<int64_t>(FaultAddress)));
  }

  Emitter._VStoreVectorElement(OpSize::i256Bit, OpSize::i16Bit, ContextLane.Node, 14,
                               Emitter.Constant(static_cast<int64_t>(GuestStoreBase)));
  Emitter._VStoreVectorElement(OpSize::i256Bit, OpSize::i32Bit, ContextLane.Node, 5,
                               Emitter.Constant(static_cast<int64_t>(GuestStoreBase + 4)));
  Emitter._StoreContextPair(OpSize::i256Bit, RegClass::FPR, ContextLane.Node, Second.Node, Destination256);
  Emitter._ExitFunction(OpSize::i64Bit, Emitter.Constant(static_cast<int64_t>(ReturnRIP)), BranchHint::None, Emitter.Invalid(),
                        Emitter.Invalid());

  Thread->PassManager->Run(&Emitter);
  const IRListView IR = Emitter.ViewIR();
  if (!IR.PostRA() || IR.GetHeader()->BlockCount != 1) {
    std::fprintf(stderr, "synthetic vector-element IR did not reach postRA state\n");
    return false;
  }

  size_t StandardLoadCount = 0;
  size_t WasmLoadCount = 0;
  size_t ContextLoadCount = 0;
  size_t StoreCount = 0;
  size_t TiedAliasCount = 0;
  const auto HasTiedFPR = [&IR](IR::Ref DestinationNode, IR::OrderedNodeWrapper Source) {
    const IR::PhysicalRegister Destination {DestinationNode};
    const IR::PhysicalRegister SourceRegister = Source.IsImmediate() ? IR::PhysicalRegister(Source) : IR::PhysicalRegister(IR.GetNode(Source));
    return (Destination.AsRegClass() == RegClass::FPR || Destination.AsRegClass() == RegClass::FPRFixed) &&
           Destination.AsRegClass() == SourceRegister.AsRegClass() && Destination.Reg == SourceRegister.Reg;
  };
  for (auto [BlockNode, BlockHeader] : IR.GetBlocks()) {
    (void)BlockHeader;
    for (auto [CodeNode, Op] : IR.GetCode(BlockNode)) {
      switch (Op->Op) {
      case IROps::OP_VLOADVECTORELEMENT: {
        ++StandardLoadCount;
        const auto* Load = IR.GetOp<IROp_VLoadVectorElement>(CodeNode);
        TiedAliasCount += HasTiedFPR(CodeNode, Load->DstSrc);
        break;
      }
      case IROps::OP_WASMVLOADVECTORELEMENT: {
        ++WasmLoadCount;
        const auto* Load = IR.GetOp<IROp_WasmVLoadVectorElement>(CodeNode);
        TiedAliasCount += HasTiedFPR(CodeNode, Load->DstSrc);
        break;
      }
      case IROps::OP_WASMVLOADCONTEXTELEMENT: {
        ++ContextLoadCount;
        const auto* Load = IR.GetOp<IROp_WasmVLoadContextElement>(CodeNode);
        TiedAliasCount += HasTiedFPR(CodeNode, Load->DstSrc);
        break;
      }
      case IROps::OP_VSTOREVECTORELEMENT: ++StoreCount; break;
      default: break;
      }
      (void)CodeNode;
    }
  }
  const size_t ExpectedLoadCount = FaultCase ? 5 : 4;
  const size_t ExpectedTiedAliasCount = ExpectedLoadCount - (FaultCase ? 1 : 0) + ContextLoadCount;
  if (StandardLoadCount + WasmLoadCount != ExpectedLoadCount || ContextLoadCount != 1 || StoreCount != 2 ||
      TiedAliasCount != ExpectedTiedAliasCount) {
    std::fprintf(stderr, "synthetic vector-element probe missed i256 ops or tied aliases (standard=%zu, wasm=%zu, context=%zu, store=%zu, aliases=%zu)\n",
                 StandardLoadCount, WasmLoadCount, ContextLoadCount, StoreCount, TiedAliasCount);
    return false;
  }

  CodeEmitter::ModuleBuilder Builder;
  const auto SystemImports = AddSystemImports(Builder, IR, 1);
  if (!SystemImports) {
    return false;
  }
  const auto Compilation = CPU::CompileWasm64IR(IR, GuestEntry, false, std::nullopt, *SystemImports);
  if (!WriteModule(Builder, Prefix + ".wasm", Compilation)) {
    std::fprintf(stderr, "could not write synthetic vector-element module\n");
    return false;
  }

  std::ofstream Manifest {Prefix + ".json"};
  Manifest << "{\n"
           << "  \"kind\": \"synthetic-vector-memory-element-256\",\n"
           << "  \"normal_x86_frontend_path\": false,\n"
           << "  \"fault_case\": " << (FaultCase ? "true" : "false") << ",\n"
           << "  \"frame_size\": " << FrameSize << ",\n"
           << "  \"state_pointer\": " << StatePointer << ",\n"
           << "  \"guest_entry\": \"0x" << std::hex << GuestEntry << "\",\n"
           << "  \"return_rip\": \"0x" << ReturnRIP << "\",\n"
           << "  \"rip_offset\": " << std::dec << offsetof(Core::CpuStateFrame, State.rip) << ",\n"
           << "  \"dispatch_budget_offset\": " << offsetof(Core::CpuStateFrame, CooperativeDispatchBudget) << ",\n"
           << "  \"synchronous_fault_offset\": " << offsetof(Core::CpuStateFrame, SynchronousFaultData) << ",\n"
           << "  \"memory_fault_address_offset\": " << offsetof(Core::CpuStateFrame, WasmMemoryFaultAddress) << ",\n"
           << "  \"source256\": " << Source256 << ",\n"
           << "  \"destination256\": " << Destination256 << ",\n"
           << "  \"context_index\": " << ContextIndex << ",\n"
           << "  \"guest_input_base\": \"0x" << std::hex << GuestInputBase << "\",\n"
           << "  \"guest_store_base\": \"0x" << std::hex << GuestStoreBase << "\",\n"
           << "  \"fault_address\": \"0x" << std::hex << FaultAddress << "\",\n"
           << "  \"standard_load_count\": " << StandardLoadCount << ",\n"
           << "  \"wasm_load_count\": " << WasmLoadCount << ",\n"
           << "  \"context_load_count\": " << ContextLoadCount << ",\n"
           << "  \"tied_alias_count\": " << TiedAliasCount << ",\n"
           << "  \"store_count\": " << StoreCount << "\n"
           << "}\n";
  return Manifest.good();
}

bool CompileVectorMove256Probe(FEXCore::Context::ContextImpl* Impl, FEXCore::Core::InternalThreadState* Thread,
                               const std::string& Prefix) {
  using namespace FEXCore;
  using namespace FEXCore::IR;

  constexpr uint64_t GuestEntry = 0x1000;
  constexpr uint64_t ReturnRIP = GuestEntry + 0x10;
  constexpr uint64_t StatePointer = 0x1000;
  constexpr size_t FrameSize = sizeof(Core::CpuStateFrame);
  constexpr uint32_t SourcePair = offsetof(Core::CPUState, avx_high);
  constexpr uint32_t GPRInsertInput = SourcePair + 64;
  constexpr uint32_t OutputPair0 = SourcePair + 64;
  constexpr uint32_t OutputPair1 = OutputPair0 + 64;
  constexpr uint32_t OutputPair2 = OutputPair1 + 64;
  constexpr uint32_t ExtractOutput = offsetof(Core::CPUState, mm);
  constexpr uint32_t AliasTiedOps = 2;
  if (StatePointer + FrameSize > 64 * 1024 || OutputPair2 + 64 > sizeof(Core::CPUState) ||
      ExtractOutput + sizeof(uint64_t) > sizeof(Core::CPUState)) {
    std::fprintf(stderr, "synthetic vector-move layout does not fit its probe memory/state ranges\n");
    return false;
  }

  IR::OpDispatchBuilder Emitter {Impl, Thread};
  Emitter.ResetWorkingList();
  auto IRHeader = Emitter._IRHeader(Emitter.Invalid(), GuestEntry, 0, 0, 0);
  auto Block = Emitter.CreateCodeNode(true, 0);
  IRHeader.first->Blocks = Emitter.WrapNode(Block);
  Emitter.SetCurrentCodeBlock(Block);

  auto First = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  auto Second = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  Emitter._LoadContextPair(OpSize::i256Bit, RegClass::FPR, SourcePair, First.Node, Second.Node);
  auto GPRInsertSource = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  auto VectorInsertSource = Emitter._AllocateFPR(OpSize::i256Bit, OpSize::i256Bit);
  Emitter._LoadContextPair(OpSize::i256Bit, RegClass::FPR, GPRInsertInput, GPRInsertSource.Node, VectorInsertSource.Node);

  auto Extracted = Emitter._VExtractToGPR(OpSize::i256Bit, OpSize::i64Bit, First.Node, 3);
  auto Cast = Emitter._VCastFromGPR(OpSize::i256Bit, OpSize::i32Bit, Extracted.Node);
  auto Splat = Emitter._VDupFromGPR(OpSize::i256Bit, OpSize::i16Bit, Emitter.Constant(0x5ac3));
  auto InsertGPR = Emitter._VInsGPR(OpSize::i256Bit, OpSize::i64Bit, 2, GPRInsertSource.Node,
                                  Emitter.Constant(0x1122334455667788LL));
  auto InsertVector = Emitter._VInsElement(OpSize::i256Bit, OpSize::i64Bit, 1, 3, First.Node, Second.Node);
  auto InsertAlias = Emitter._VInsElement(OpSize::i256Bit, OpSize::i64Bit, 3, 0, VectorInsertSource.Node, VectorInsertSource.Node);
  auto DuplicateElement = Emitter._VDupElement(OpSize::i256Bit, OpSize::i64Bit, First.Node, 3);

  Emitter._StoreContext(OpSize::i64Bit, RegClass::GPR, Extracted.Node, ExtractOutput);
  Emitter._StoreContextPair(OpSize::i256Bit, RegClass::FPR, Cast.Node, Splat.Node, OutputPair0);
  Emitter._StoreContextPair(OpSize::i256Bit, RegClass::FPR, InsertGPR.Node, InsertVector.Node, OutputPair1);
  Emitter._StoreContextPair(OpSize::i256Bit, RegClass::FPR, InsertAlias.Node, DuplicateElement.Node, OutputPair2);
  Emitter._ExitFunction(OpSize::i64Bit, Emitter.Constant(static_cast<int64_t>(ReturnRIP)), BranchHint::None, Emitter.Invalid(),
                        Emitter.Invalid());

  Thread->PassManager->Run(&Emitter);
  const IRListView IR = Emitter.ViewIR();
  if (!IR.PostRA() || IR.GetHeader()->BlockCount != 1) {
    std::fprintf(stderr, "synthetic vector-move IR did not reach postRA state\n");
    return false;
  }

  size_t ExtractCount = 0;
  size_t CastCount = 0;
  size_t SplatCount = 0;
  size_t InsertGPRCount = 0;
  size_t InsertVectorCount = 0;
  size_t DuplicateCount = 0;
  size_t LegacyExtractCount = 0;
  size_t TiedAliasCount = 0;
  const auto HasTiedFPR = [&IR](IR::Ref DestinationNode, IR::OrderedNodeWrapper Source) {
    const IR::PhysicalRegister Destination {DestinationNode};
    const IR::PhysicalRegister SourceRegister = Source.IsImmediate() ? IR::PhysicalRegister(Source) : IR::PhysicalRegister(IR.GetNode(Source));
    return (Destination.AsRegClass() == RegClass::FPR || Destination.AsRegClass() == RegClass::FPRFixed) &&
           Destination.AsRegClass() == SourceRegister.AsRegClass() && Destination.Reg == SourceRegister.Reg;
  };
  for (auto [BlockNode, BlockHeader] : IR.GetBlocks()) {
    (void)BlockHeader;
    for (auto [CodeNode, Op] : IR.GetCode(BlockNode)) {
      switch (Op->Op) {
      case IROps::OP_VEXTRACTTOGPR: ++LegacyExtractCount; break;
      case IROps::OP_WASMVEXTRACTTOGPR: ++ExtractCount; break;
      case IROps::OP_VCASTFROMGPR: ++CastCount; break;
      case IROps::OP_VDUPFROMGPR: ++SplatCount; break;
      case IROps::OP_VINSGPR: {
        ++InsertGPRCount;
        const auto* Insert = IR.GetOp<IROp_VInsGPR>(CodeNode);
        TiedAliasCount += HasTiedFPR(CodeNode, Insert->DestVector);
        break;
      }
      case IROps::OP_VINSELEMENT: {
        ++InsertVectorCount;
        const auto* Insert = IR.GetOp<IROp_VInsElement>(CodeNode);
        TiedAliasCount += HasTiedFPR(CodeNode, Insert->DestVector);
        break;
      }
      case IROps::OP_VDUPELEMENT: ++DuplicateCount; break;
      default: break;
      }
    }
  }
  if (ExtractCount != 1 || LegacyExtractCount != 0 || CastCount != 1 || SplatCount != 1 || InsertGPRCount != 1 || InsertVectorCount != 2 ||
      DuplicateCount != 1 || TiedAliasCount != AliasTiedOps) {
    std::fprintf(stderr,
                 "synthetic vector-move probe missed normalized i256 ops or tied aliases (wasmExtract=%zu, legacyExtract=%zu, "
                 "cast=%zu, splat=%zu, insertGPR=%zu, insertVector=%zu, duplicate=%zu, tied=%zu)\n",
                 ExtractCount, LegacyExtractCount, CastCount, SplatCount, InsertGPRCount, InsertVectorCount, DuplicateCount, TiedAliasCount);
    return false;
  }

  CodeEmitter::ModuleBuilder Builder;
  const auto SystemImports = AddSystemImports(Builder, IR, 1);
  if (!SystemImports) {
    return false;
  }
  const auto Compilation = CPU::CompileWasm64IR(IR, GuestEntry, false, std::nullopt, *SystemImports);
  if (!WriteModule(Builder, Prefix + ".wasm", Compilation)) {
    std::fprintf(stderr, "could not write synthetic vector-move module\n");
    return false;
  }

  std::ofstream Manifest {Prefix + ".json"};
  Manifest << "{\n"
           << "  \"kind\": \"synthetic-vector-move-256\",\n"
           << "  \"normal_x86_frontend_path\": false,\n"
           << "  \"frame_size\": " << FrameSize << ",\n"
           << "  \"state_pointer\": " << StatePointer << ",\n"
           << "  \"guest_entry\": \"0x" << std::hex << GuestEntry << "\",\n"
           << "  \"return_rip\": \"0x" << ReturnRIP << "\",\n"
           << "  \"rip_offset\": " << std::dec << offsetof(Core::CpuStateFrame, State.rip) << ",\n"
           << "  \"dispatch_budget_offset\": " << offsetof(Core::CpuStateFrame, CooperativeDispatchBudget) << ",\n"
           << "  \"source_pair\": " << SourcePair << ",\n"
           << "  \"output_pair_0\": " << OutputPair0 << ",\n"
           << "  \"output_pair_1\": " << OutputPair1 << ",\n"
           << "  \"output_pair_2\": " << OutputPair2 << ",\n"
           << "  \"extract_output\": " << ExtractOutput << ",\n"
           << "  \"extract_count\": " << ExtractCount << ",\n"
           << "  \"legacy_extract_count\": " << LegacyExtractCount << ",\n"
           << "  \"cast_count\": " << CastCount << ",\n"
           << "  \"splat_count\": " << SplatCount << ",\n"
           << "  \"insert_gpr_count\": " << InsertGPRCount << ",\n"
           << "  \"insert_vector_count\": " << InsertVectorCount << ",\n"
           << "  \"duplicate_count\": " << DuplicateCount << ",\n"
           << "  \"tied_alias_count\": " << TiedAliasCount << "\n"
           << "}\n";
  return Manifest.good();
}

void WriteJSONString(std::ostream& Out, std::string_view Value) {
  Out.put('"');
  for (const unsigned char Character : Value) {
    switch (Character) {
    case '"': Out << "\\\""; break;
    case '\\': Out << "\\\\"; break;
    case '\b': Out << "\\b"; break;
    case '\f': Out << "\\f"; break;
    case '\n': Out << "\\n"; break;
    case '\r': Out << "\\r"; break;
    case '\t': Out << "\\t"; break;
    default:
      if (Character < 0x20) {
        constexpr char Hex[] = "0123456789abcdef";
        Out << "\\u00" << Hex[Character >> 4] << Hex[Character & 0xf];
      } else {
        Out.put(static_cast<char>(Character));
      }
      break;
    }
  }
  Out.put('"');
}

bool WriteManifest(const std::string& Path, uint64_t GuestEntry, uint64_t SyscallRIP, uint64_t NextRIP, uint32_t BlockCount, size_t InstructionCount,
                   size_t InstructionLength, bool CheckGuestMemory, bool CheckBranch, bool CheckFoldBranch, uint32_t DataOffset,
                   uint32_t DataValue, const FEXCore::Core::CpuStateFrame& InitialFrame, const WasmIRProbe::ELFInput* ELF = nullptr) {
  using Frame = FEXCore::Core::CpuStateFrame;
  const FEXCore::Core::CPUState ResetState;
  constexpr size_t NamedVectorConstantsOffset = offsetof(Frame, Pointers.NamedVectorConstants);
  constexpr size_t NamedVectorConstantsSize = sizeof(InitialFrame.Pointers.NamedVectorConstants);
  constexpr size_t CooperativeDispatchBudgetOffset = offsetof(Frame, CooperativeDispatchBudget);
  constexpr size_t CooperativeDispatchBudgetSize = sizeof(Frame::CooperativeDispatchBudget);
  static_assert(CooperativeDispatchBudgetSize == sizeof(uint32_t));
  if (NamedVectorConstantsOffset > sizeof(Frame) || NamedVectorConstantsSize > sizeof(Frame) - NamedVectorConstantsOffset) {
    std::fprintf(stderr, "named vector constants do not fit in CpuStateFrame\n");
    return false;
  }
  if (CooperativeDispatchBudgetOffset > sizeof(Frame) || CooperativeDispatchBudgetSize > sizeof(Frame) - CooperativeDispatchBudgetOffset) {
    std::fprintf(stderr, "cooperative dispatch budget does not fit in CpuStateFrame\n");
    return false;
  }
  // Serialize the inline copy only; the named and indexed pointer tables contain host addresses.
  const auto* NamedVectorConstantsBytes = reinterpret_cast<const uint8_t*>(InitialFrame.Pointers.NamedVectorConstants);
  WasmIRProbe::ELFProcessStackImage InitialStack;
  if (ELF != nullptr) {
    const auto Metadata = ELF->GetInitialStackMetadata();
    if (!Metadata || ELF->StackTop() < WasmIRProbe::GuestStackReserve) {
      std::fprintf(stderr, "ELF initial stack requires mapped program headers and a reserved stack\n");
      return false;
    }
    const std::array<std::string_view, 1> Arguments {ELF->Path()};
    WasmIRProbe::ELFProcessStackParams Params {
      .StackLimit = ELF->StackTop() - WasmIRProbe::GuestStackReserve,
      .StackTop = ELF->StackTop(),
      .PHDR = Metadata->PHDR,
      .PHENT = Metadata->PHENT,
      .PHNUM = Metadata->PHNUM,
      .Entry = Metadata->Entry,
      .PageSize = Metadata->PageSize,
      .ExecutablePath = ELF->Path(),
      .Argv = Arguments,
      .UID = getuid(),
      .EUID = geteuid(),
      .GID = getgid(),
      .EGID = getegid(),
    };
    std::string Error;
    if (getentropy(Params.Random.data(), Params.Random.size()) != 0) {
      std::fprintf(stderr, "could not obtain ELF initial stack random bytes: %s\n", std::strerror(errno));
      return false;
    }
    if (!WasmIRProbe::BuildELFProcessStack(Params, InitialStack, Error)) {
      std::fprintf(stderr, "could not construct ELF initial stack: %s\n", Error.c_str());
      return false;
    }
  }
  std::ofstream Out {Path};
  if (!Out) {
    return false;
  }

  Out << "{\n"
      << "  \"guest_entry\": \"0x" << std::hex << GuestEntry << "\",\n"
      << std::dec;
  if (ELF == nullptr) {
    Out << "  \"syscall_rip\": \"0x" << std::hex << SyscallRIP << "\",\n"
        << "  \"next_rip\": \"0x" << NextRIP << "\",\n"
        << std::dec;
  }
  Out << "  \"block_count\": " << BlockCount << ",\n"
      << "  \"instruction_count\": " << InstructionCount << ",\n"
      << "  \"instruction_length\": " << InstructionLength << ",\n";
  if (ELF == nullptr) {
    Out << "  \"expected_reason\": 1,\n"
        << "  \"expected_rax\": " << GuestSyscallNumber << ",\n"
        << "  \"expected_rbx\": " << DataValue << ",\n"
        << "  \"check_guest_memory\": " << (CheckGuestMemory ? "true" : "false") << ",\n"
        << "  \"check_branch\": " << (CheckBranch ? "true" : "false") << ",\n"
        << "  \"check_fold_branch\": " << (CheckFoldBranch ? "true" : "false") << ",\n"
        << "  \"guest_memory_offset\": " << DataOffset << ",\n"
        << "  \"expected_memory_u32\": " << DataValue << ",\n"
        << "  \"branch_cases\": [\n"
        << "    {\"input_rax\": 5, \"expected_rbx\": 2},\n"
        << "    {\"input_rax\": 3, \"expected_rbx\": 1}\n"
        << "  ],\n";
  } else {
    Out << "  \"memory_pages\": " << ELF->MemoryPages() << ",\n"
        << "  \"stack_top\": \"0x" << std::hex << ELF->StackTop() << "\",\n"
        << std::dec
        << "  \"initial_stack\": {\"rsp\": \"0x" << std::hex << InitialStack.RSP
        << "\", \"bytes\": [" << std::dec;
    for (size_t Index = 0; Index < InitialStack.Bytes.size(); ++Index) {
      Out << (Index == 0 ? "" : ",") << static_cast<unsigned>(InitialStack.Bytes[Index]);
    }
    Out << "]},\n"
        << "  \"elf_input\": {\n"
        << "    \"path\": ";
    WriteJSONString(Out, ELF->Path());
    Out << ",\n"
        << "    \"entry\": \"0x" << std::hex << ELF->Entry() << "\",\n"
        << "    \"load_bias\": \"0x" << ELF->LoadBias() << "\",\n"
        << std::dec
        << "    \"relocations\": [\n";
    const auto& Relocations = ELF->GetRelocations();
    for (size_t Index = 0; Index < Relocations.size(); ++Index) {
      const auto& Relocation = Relocations[Index];
      Out << "      {\"address\": \"0x" << std::hex << Relocation.Address
          << "\", \"value\": \"0x" << Relocation.Value << "\"}"
          << (Index + 1 == Relocations.size() ? "\n" : ",\n");
    }
    Out << std::dec
        << "    ],\n"
        << "    \"segments\": [\n";
    const auto& Segments = ELF->GetSegments();
    for (size_t Index = 0; Index < Segments.size(); ++Index) {
      const auto& Segment = Segments[Index];
      Out << "      {\"address\": \"0x" << std::hex << Segment.Address
          << "\", \"mem_size\": \"0x" << Segment.MemSize
          << "\", \"flags\": " << std::dec << Segment.Flags
          << ", \"file_offset\": \"0x" << std::hex << Segment.FileOffset
          << "\", \"file_size\": \"0x" << Segment.FileSize << "\"}"
          << (Index + 1 == Segments.size() ? "\n" : ",\n");
    }
    Out << "    ]\n"
        << "  },\n";
  }
  Out << std::dec;
  Out << "  \"frame\": {\n"
      << "    \"size\": " << sizeof(Frame) << ",\n"
      << "    \"named_vector_constants_offset\": " << NamedVectorConstantsOffset << ",\n"
      << "    \"named_vector_constants_size\": " << NamedVectorConstantsSize << ",\n"
      << "    \"cooperative_dispatch_budget_offset\": " << CooperativeDispatchBudgetOffset << ",\n"
      << "    \"cooperative_dispatch_budget_size\": " << CooperativeDispatchBudgetSize << ",\n"
      << "    \"rip_offset\": " << offsetof(Frame, State.rip) << ",\n"
      << "    \"synchronous_fault_offset\": " << offsetof(Frame, SynchronousFaultData) << ",\n"
      << "    \"memory_fault_address_offset\": " << offsetof(Frame, WasmMemoryFaultAddress) << ",\n"
      << "    \"signal_restore_generation_offset\": " << offsetof(Frame, WasmSignalRestoreGeneration) << ",\n"
      << "    \"gregs_offset\": " << offsetof(Frame, State.gregs[0]) << ",\n"
      << "    \"register_size\": " << sizeof(Frame::State.gregs[0]) << ",\n"
      << "    \"xmm0_offset\": " << offsetof(Frame, State.xmm) << ",\n"
      << "    \"flags_offset\": " << offsetof(Frame, State.flags) << ",\n"
      << "    \"pf_offset\": " << offsetof(Frame, State.pf_raw) << ",\n"
      << "    \"af_offset\": " << offsetof(Frame, State.af_raw) << ",\n"
      << "    \"mxcsr_offset\": " << offsetof(Frame, State.mxcsr) << ",\n"
      << "    \"fcw_offset\": " << offsetof(Frame, State.FCW) << ",\n"
      << "    \"x87_invalid_offset\": " << offsetof(Frame, State.flags[FEXCore::X86State::X87FLAG_IE_LOC]) << ",\n"
      << "    \"reset_pf\": " << ResetState.pf_raw << ",\n"
      << "    \"reset_af\": " << ResetState.af_raw << ",\n"
      << "    \"reset_mxcsr\": " << ResetState.mxcsr << ",\n"
      << "    \"reset_fcw\": " << ResetState.FCW << ",\n"
      << "    \"reset_flags\": [";
  for (size_t Index = 0; Index < sizeof(ResetState.flags); ++Index) {
    Out << (Index == 0 ? "" : ",") << static_cast<unsigned>(ResetState.flags[Index]);
  }
  Out << "],\n"
      << "    \"rax_index\": " << FEXCore::X86State::REG_RAX << ",\n"
      << "    \"rcx_index\": " << FEXCore::X86State::REG_RCX << ",\n"
      << "    \"rbx_index\": " << FEXCore::X86State::REG_RBX << ",\n"
      << "    \"r11_index\": " << FEXCore::X86State::REG_R11 << ",\n"
      << "    \"rdx_index\": " << FEXCore::X86State::REG_RDX << ",\n"
      << "    \"rsp_index\": " << FEXCore::X86State::REG_RSP << ",\n"
      << "    \"rsi_index\": " << FEXCore::X86State::REG_RSI << ",\n"
      << "    \"rdi_index\": " << FEXCore::X86State::REG_RDI << "\n"
      << "  },\n"
      << "  \"named_vector_constants_bytes\": [";
  for (size_t Index = 0; Index < NamedVectorConstantsSize; ++Index) {
    Out << (Index == 0 ? "" : ",") << static_cast<unsigned>(NamedVectorConstantsBytes[Index]);
  }
  Out << "]\n"
      << "}\n";
  return Out.good();
}

void PrintIR(const FEXCore::IR::IRListView& IR) {
  std::fprintf(stderr, "postRA=%s blocks=%u\n", IR.PostRA() ? "true" : "false", IR.GetHeader()->BlockCount);
  for (auto [BlockNode, BlockHeader] : IR.GetBlocks()) {
    (void)BlockHeader;
    const auto* Block = IR.GetOp<FEXCore::IR::IROp_CodeBlock>(BlockNode);
    const auto BlockNodeID = IR.WrapNode(BlockNode).ID();
    std::fprintf(stderr, " block id=%u node=%u entry=%s guest_offset=%u\n", Block->ID, BlockNodeID.Value,
                 Block->EntryPoint ? "true" : "false", Block->GuestEntryOffset);
    for (auto [CodeNode, Op] : IR.GetCode(BlockNode)) {
      (void)CodeNode;
      const std::string_view Name = FEXCore::IR::GetName(Op->Op);
      std::fprintf(stderr, "  %.*s\n", static_cast<int>(Name.size()), Name.data());
      const auto PrintValue = [&IR](const char* Name, FEXCore::IR::OrderedNodeWrapper Value) {
        if (Value.IsInvalid()) {
          std::fprintf(stderr, "    %s=<invalid>\n", Name);
          return;
        }
        if (Value.IsImmediate()) {
          const FEXCore::IR::PhysicalRegister Register {Value};
          std::fprintf(stderr, "    %s=physical(class=%u,reg=%u)\n", Name,
                       static_cast<unsigned>(Register.AsRegClass()), Register.Reg);
          return;
        }

        const auto* ValueHeader = IR.GetOp<FEXCore::IR::IROp_Header>(Value);
        std::fprintf(stderr, "    %s=op(%.*s,size=%u,node=%u)", Name,
                     static_cast<int>(FEXCore::IR::GetName(ValueHeader->Op).size()),
                     FEXCore::IR::GetName(ValueHeader->Op).data(), static_cast<unsigned>(ValueHeader->Size),
                     Value.ID().Value);
        if (ValueHeader->Op == FEXCore::IR::IROps::OP_INLINECONSTANT) {
          const auto* Constant = IR.GetOp<FEXCore::IR::IROp_InlineConstant>(Value);
          std::fprintf(stderr, " constant=0x%" PRIx64, Constant->Constant);
        } else if (ValueHeader->Op == FEXCore::IR::IROps::OP_INLINEENTRYPOINTOFFSET) {
          const auto* Offset = IR.GetOp<FEXCore::IR::IROp_InlineEntrypointOffset>(Value);
          std::fprintf(stderr, " offset=%" PRIu64, Offset->Offset);
        }
        std::fputc('\n', stderr);
      };

      if (Op->Op == FEXCore::IR::IROps::OP_SUBWITHFLAGS) {
        const auto* Sub = IR.GetOp<FEXCore::IR::IROp_SubWithFlags>(CodeNode);
        std::fprintf(stderr, "    size=%u\n", static_cast<unsigned>(Op->Size));
        PrintValue("src1", Sub->Src1);
        PrintValue("src2", Sub->Src2);
      } else if (Op->Op == FEXCore::IR::IROps::OP_JUMP) {
        const auto* Jump = IR.GetOp<FEXCore::IR::IROp_Jump>(CodeNode);
        std::fprintf(stderr, "    target_node=%u\n", Jump->TargetBlock.ID().Value);
      } else if (Op->Op == FEXCore::IR::IROps::OP_CONDJUMP) {
        const auto* Jump = IR.GetOp<FEXCore::IR::IROp_CondJump>(CodeNode);
        std::fprintf(stderr, "    cond=%u compare_size=%u from_nzcv=%s true_node=%u false_node=%u\n",
                     static_cast<unsigned>(Jump->Cond), static_cast<unsigned>(Jump->CompareSize),
                     Jump->FromNZCV ? "true" : "false", Jump->TrueBlock.ID().Value, Jump->FalseBlock.ID().Value);
      }
      if (Op->Op == FEXCore::IR::IROps::OP_NZCVSELECT) {
        const auto* Select = IR.GetOp<FEXCore::IR::IROp_NZCVSelect>(CodeNode);
        std::fprintf(stderr, "    CondClass=%u\n", static_cast<unsigned>(Select->Cond));
      }
    }
  }
}

bool ParseUnsigned(std::string_view Text, uint64_t& Value) {
  int Base = 10;
  if (Text.starts_with("0x") || Text.starts_with("0X")) {
    Text.remove_prefix(2);
    Base = 16;
  }
  if (Text.empty()) {
    return false;
  }
  const auto [End, Error] = std::from_chars(Text.data(), Text.data() + Text.size(), Value, Base);
  return Error == std::errc {} && End == Text.data() + Text.size();
}

bool ParseU32(std::string_view Text, uint32_t& Value) {
  uint64_t Parsed {};
  if (!ParseUnsigned(Text, Parsed) || Parsed > std::numeric_limits<uint32_t>::max()) {
    return false;
  }
  Value = static_cast<uint32_t>(Parsed);
  return true;
}

int RunRandomQuery(int argc, char** argv) {
  if (argc != 3 || (std::string_view {argv[2]} != "0" && std::string_view {argv[2]} != "1")) {
    std::fprintf(stderr, "usage: %s --random-query 0|1\n", argv[0]);
    return 2;
  }
  const uint64_t Reseed = argv[2][0] == '1' ? 1 : 0;

  // The real helper currently needs only its Frame argument as an ABI slot;
  // its implementation obtains entropy directly from the Linux kernel RNG.
  FEXCore::Core::CpuStateFrame Frame {};
  const FEXWasmRandomVector Result = FEXWasmRandom(&Frame, Reseed);
  if (Result[1] > 1 || (Result[1] == 0 && Result[0] != 0)) {
    std::fprintf(stderr, "FEXWasmRandom returned an invalid value/valid pair\n");
    return 1;
  }
  std::printf("{\"value\":\"0x%016" PRIx64 "\",\"valid\":%" PRIu64 "}\n", Result[0], Result[1]);
  return 0;
}

enum class SystemQueryKind {
  CPUID,
  XGetBV,
  CycleCounter,
  ProcessorID,
};

int RunSystemQuery(int argc, char** argv, SystemQueryKind Query, bool EnableSoftwareRNG) {
  uint32_t Function {};
  uint32_t Leaf {};
  const bool CPUIDQuery = Query == SystemQueryKind::CPUID;
  const bool XGetBVQuery = Query == SystemQueryKind::XGetBV;
  const bool ValidArguments = CPUIDQuery
    ? argc == 4 && ParseU32(argv[2], Function) && ParseU32(argv[3], Leaf)
    : XGetBVQuery ? argc == 3 && ParseU32(argv[2], Function)
                  : argc == 2;
  if (!ValidArguments) {
    const char* Usage = nullptr;
    switch (Query) {
    case SystemQueryKind::CPUID: Usage = "--cpuid-query <u32 function> <u32 leaf>"; break;
    case SystemQueryKind::XGetBV: Usage = "--xgetbv-query <u32 function>"; break;
    case SystemQueryKind::CycleCounter: Usage = "--cyclecounter-query"; break;
    case SystemQueryKind::ProcessorID: Usage = "--processorid-query"; break;
    }
    std::fprintf(stderr, "usage: %s %s\n", argv[0], Usage);
    return 2;
  }

  LogMan::Throw::InstallHandler(ThrowAndAbort);
  LogMan::Msg::InstallHandler(PrintFEXMessage);
  FEXCore::Config::Initialize();
  FEXCore::Config::Load();
  FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
  if (EnableSoftwareRNG) {
    FEXCore::Config::Set(FEXCore::Config::CONFIG_SOFTWARERNG, "1");
  }

  // These are the same FEX Context services used by the production Wasm
  // bridge. This path does not load or execute a guest ELF image.
  FEXCore::HostFeatures HostFeatures = FEX::FetchHostFeatures();
  FEX::ApplyWasmHostFeatures(HostFeatures);
  auto Context = FEXCore::Context::Context::CreateNewContext(HostFeatures);
  if (Query == SystemQueryKind::CPUID) {
    const auto Result = Context->RunCPUIDFunction(Function, Leaf);
    std::printf("{\"eax\":%u,\"ebx\":%u,\"ecx\":%u,\"edx\":%u}\n",
                Result.eax, Result.ebx, Result.ecx, Result.edx);
  } else if (Query == SystemQueryKind::XGetBV) {
    const auto Result = Context->RunXCRFunction(Function);
    const uint64_t Value = (static_cast<uint64_t>(Result.edx) << 32) | Result.eax;
    std::printf("{\"value\":\"0x%016" PRIx64 "\"}\n", Value);
  } else {
    // The runtime helpers intentionally consume the same Frame -> Thread ->
    // Context chain as a production import. This minimal thread is sufficient
    // for those helpers and avoids starting a guest execution thread.
    FEXCore::Core::InternalThreadState Thread {.CTX = Context.get()};
    FEXCore::Core::CpuStateFrame Frame {};
    Frame.Thread = &Thread;
    const uint64_t Value = Query == SystemQueryKind::CycleCounter
      ? FEXWasmCycleCounter(&Frame)
      : FEXWasmProcessorID(&Frame);
    std::printf("{\"value\":\"0x%016" PRIx64 "\"}\n", Value);
  }
  Context.reset();
  FEXCore::Config::Shutdown();
  return 0;
}
} // namespace

int main(int argc, char** argv) {
  bool EnableSoftwareRNG = false;
  bool EnableX87Reduced = false;
  bool ContextPair256Case = false;
  bool VectorMemoryElement256Case = false;
  bool VectorMemoryElement256FaultCase = false;
  bool VectorMove256Case = false;
  std::vector<char*> Arguments;
  Arguments.reserve(static_cast<size_t>(argc) + 1);
  Arguments.push_back(argv[0]);
  for (int Index = 1; Index < argc; ++Index) {
    if (std::string_view {argv[Index]} == "--software-rng") {
      if (EnableSoftwareRNG) {
        std::fprintf(stderr, "--software-rng may only be specified once\n");
        return 2;
      }
      EnableSoftwareRNG = true;
    } else if (std::string_view {argv[Index]} == "--x87-reduced") {
      if (EnableX87Reduced) {
        std::fprintf(stderr, "--x87-reduced may only be specified once\n");
        return 2;
      }
      EnableX87Reduced = true;
    } else {
      Arguments.push_back(argv[Index]);
    }
  }
  Arguments.push_back(nullptr);
  argc = static_cast<int>(Arguments.size()) - 1;
  argv = Arguments.data();

  const std::string_view Mode = argc > 1 ? argv[1] : "";
  if (Mode == "--softfloat-query") {
    return FEXCore::CPU::Wasm64::Probe::RunSoftFloatQuery(argc, argv);
  }
  if (Mode == "--sse-float-query") {
    return FEXCore::CPU::Wasm64::Probe::RunSSEFloatQuery(argc, argv);
  }
  if (Mode == "--sse-fma-query") {
    return FEXCore::CPU::Wasm64::Probe::RunSSEFMAQuery(argc, argv);
  }
  if (Mode == "--sse-half-query") {
    return FEXCore::CPU::Wasm64::Probe::RunSSEHalfQuery(argc, argv);
  }
  if (Mode == "--random-query") {
    return RunRandomQuery(argc, argv);
  }
  if (Mode == "--cpuid-query") {
    return RunSystemQuery(argc, argv, SystemQueryKind::CPUID, EnableSoftwareRNG);
  }
  if (Mode == "--xgetbv-query") {
    return RunSystemQuery(argc, argv, SystemQueryKind::XGetBV, EnableSoftwareRNG);
  }
  if (Mode == "--cyclecounter-query") {
    return RunSystemQuery(argc, argv, SystemQueryKind::CycleCounter, EnableSoftwareRNG);
  }
  if (Mode == "--processorid-query") {
    return RunSystemQuery(argc, argv, SystemQueryKind::ProcessorID, EnableSoftwareRNG);
  }
  const bool ELFCase = Mode == "--elf";
  const bool MemoryCase = Mode == "--memory";
  const bool BranchCase = Mode == "--branch";
  const bool FoldBranchCase = Mode == "--fold-branch";
  ContextPair256Case = Mode == "--context-pair-256";
  VectorMemoryElement256Case = Mode == "--vector-memory-element-256";
  VectorMemoryElement256FaultCase = Mode == "--vector-memory-element-256-fault";
  VectorMove256Case = Mode == "--vector-move-256";
  const bool AnyBranchCase = BranchCase || FoldBranchCase;
  const bool AnyVectorMemoryElement256Case = VectorMemoryElement256Case || VectorMemoryElement256FaultCase;
  const int PrefixIndex = MemoryCase || AnyBranchCase || ContextPair256Case || AnyVectorMemoryElement256Case || VectorMove256Case ? 2 : 1;
  const std::string DefaultPrefix = MemoryCase ? "/tmp/fex-wasm-ir-probe-memory"
    : BranchCase ? "/tmp/fex-wasm-ir-probe-branch"
    : FoldBranchCase ? "/tmp/fex-wasm-ir-probe-fold-branch"
    : ContextPair256Case ? "/tmp/fex-wasm-ir-probe-context-pair-256"
    : VectorMemoryElement256Case ? "/tmp/fex-wasm-ir-probe-vector-memory-element-256"
    : VectorMemoryElement256FaultCase ? "/tmp/fex-wasm-ir-probe-vector-memory-element-256-fault"
    : VectorMove256Case ? "/tmp/fex-wasm-ir-probe-vector-move-256"
    : ELFCase ? "/tmp/fex-wasm-ir-probe-elf"
                 : "/tmp/fex-wasm-ir-probe";
  std::string Prefix = DefaultPrefix;
  std::string ELFPath;
  std::optional<uint64_t> RequestedEntry;
  if (ELFCase) {
    if (argc < 3) {
      std::fprintf(stderr, "usage: %s [--software-rng] [--x87-reduced] --elf PATH [PREFIX] [--entry RIP]\n", argv[0]);
      return 2;
    }
    ELFPath = argv[2];
    int Argument = 3;
    if (Argument < argc && std::string_view {argv[Argument]} != "--entry") {
      Prefix = argv[Argument++];
    }
    if (Argument < argc) {
      uint64_t ParsedEntry {};
      if (std::string_view {argv[Argument]} != "--entry" || Argument + 1 >= argc ||
          !ParseUnsigned(argv[Argument + 1], ParsedEntry)) {
        std::fprintf(stderr, "usage: %s [--software-rng] [--x87-reduced] --elf PATH [PREFIX] [--entry RIP]\n", argv[0]);
        return 2;
      }
      RequestedEntry = ParsedEntry;
      Argument += 2;
    }
    if (Argument != argc) {
      std::fprintf(stderr, "usage: %s [--software-rng] [--x87-reduced] --elf PATH [PREFIX] [--entry RIP]\n", argv[0]);
      return 2;
    }
  } else if (ContextPair256Case) {
    if (argc != 3) {
      std::fprintf(stderr, "usage: %s [--software-rng] [--x87-reduced] --context-pair-256 PREFIX\n", argv[0]);
      return 2;
    }
    Prefix = argv[2];
  } else if (AnyVectorMemoryElement256Case) {
    if (argc != 3) {
      std::fprintf(stderr, "usage: %s [--software-rng] [--x87-reduced] --vector-memory-element-256[-fault] PREFIX\n", argv[0]);
      return 2;
    }
    Prefix = argv[2];
  } else if (VectorMove256Case) {
    if (argc != 3) {
      std::fprintf(stderr, "usage: %s [--software-rng] [--x87-reduced] --vector-move-256 PREFIX\n", argv[0]);
      return 2;
    }
    Prefix = argv[2];
  } else if (argc > PrefixIndex) {
    Prefix = argv[PrefixIndex];
  }
  const std::string ModulePath = Prefix + ".wasm";
  const std::string ManifestPath = Prefix + ".json";

  // A failed compile must not leave an earlier module that looks current.
  std::remove(ModulePath.c_str());
  std::remove(ManifestPath.c_str());

  WasmIRProbe::ELFInput ELF;
  if (ELFCase) {
    std::string Error;
    if (!ELF.Load(ELFPath, RequestedEntry, Error)) {
      std::fprintf(stderr, "could not load static ELF/PIE input %s: %s\n", ELFPath.c_str(), Error.c_str());
      return 1;
    }
  }

  LogMan::Throw::InstallHandler(ThrowAndAbort);
  LogMan::Msg::InstallHandler(PrintFEXMessage);
  FEXCore::Config::Initialize();
  FEXCore::Config::Load();
  FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
  if (EnableSoftwareRNG) {
    FEXCore::Config::Set(FEXCore::Config::CONFIG_SOFTWARERNG, "1");
  }
  if (EnableX87Reduced) {
    FEXCore::Config::Set(FEXCore::Config::CONFIG_X87REDUCEDPRECISION, "1");
  }

  alignas(FEXCore::Utils::FEX_PAGE_SIZE) std::array<uint8_t, GuestCodeRangeSize> GuestCode {};
  constexpr std::array<uint8_t, 7> SyscallProgram {0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05}; // mov eax,39; syscall
  constexpr std::array<uint8_t, 24> BranchProgram {
    0x83, 0xf8, 0x05,                                     // cmp eax,5
    0x74, 0x07,                                           // je +7 (offset 12)
    0xbb, 0x01, 0x00, 0x00, 0x00,                       // mov ebx,1
    0xeb, 0x05,                                           // jmp +5 (offset 17)
    0xbb, 0x02, 0x00, 0x00, 0x00,                       // mov ebx,2
    0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05,           // mov eax,39; syscall
  };
  constexpr std::array<uint8_t, 27> FoldBranchProgram {
    0x83, 0xf8, 0x05,                                     // cmp eax,5
    0x74, 0x07,                                           // je +7 (offset 12)
    0xbb, 0x01, 0x00, 0x00, 0x00,                       // mov ebx,1
    0xeb, 0x05,                                           // jmp +5 (offset 17)
    0xbb, 0x02, 0x00, 0x00, 0x00,                       // mov ebx,2
    0x83, 0xf9, 0x07,                                     // cmp ecx,7 (join at offset 17)
    0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05,           // mov eax,39; syscall
  };
  constexpr std::array<uint8_t, 20> MemoryProgram {
    0xb8, 0x00, 0x20, 0x00, 0x00,                         // mov eax,0x2000
    0xc7, 0x00, 0x78, 0x56, 0x34, 0x12,                 // mov dword ptr [rax],0x12345678
    0x8b, 0x18,                                         // mov ebx,dword ptr [rax]
    0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05,         // mov eax,39; syscall
  };
  const std::span<const uint8_t> Program = BranchCase
    ? std::span<const uint8_t> {BranchProgram}
    : FoldBranchCase ? std::span<const uint8_t> {FoldBranchProgram}
    : MemoryCase ? std::span<const uint8_t> {MemoryProgram}
                 : std::span<const uint8_t> {SyscallProgram};
  if (!ELFCase) {
    std::copy(Program.begin(), Program.end(), GuestCode.begin());
  }
  const uint64_t GuestEntry = ELFCase ? ELF.Entry() : reinterpret_cast<uint64_t>(GuestCode.data());

  ProbeSignalDelegator SignalDelegator;
  ProbeSyscallHandler SyscallHandler = ELFCase
    ? ProbeSyscallHandler {ELF.GetExecutableRanges()}
    : ProbeSyscallHandler {GuestEntry, GuestCode.size()};
  FEXCore::HostFeatures HostFeatures = FEX::FetchHostFeatures();
  FEX::ApplyWasmHostFeatures(HostFeatures);
  auto Context = FEXCore::Context::Context::CreateNewContext(HostFeatures);
  Context->SetSignalDelegator(&SignalDelegator);
  Context->SetSyscallHandler(&SyscallHandler);
  if (!Context->InitCore()) {
    std::fprintf(stderr, "ContextImpl::InitCore failed\n");
    return 1;
  }

  auto* Impl = static_cast<FEXCore::Context::ContextImpl*>(Context.get());
  auto* Thread = Context->CreateThread();
  FEXCore::CPU::Wasm64::ConfigureWasmPasses(*Thread->PassManager);

  if (ContextPair256Case) {
    const bool Success = CompileContextPair256Probe(Impl, Thread, Prefix);
    if (!Success) {
      std::remove(ModulePath.c_str());
      std::remove(ManifestPath.c_str());
    }
    Context->DestroyThread(Thread);
    Context.reset();
    FEXCore::Config::Shutdown();
    return Success ? 0 : 1;
  }

  if (AnyVectorMemoryElement256Case) {
    const bool Success = CompileVectorMemoryElement256Probe(Impl, Thread, Prefix, VectorMemoryElement256FaultCase);
    if (!Success) {
      std::remove(ModulePath.c_str());
      std::remove(ManifestPath.c_str());
    }
    Context->DestroyThread(Thread);
    Context.reset();
    FEXCore::Config::Shutdown();
    return Success ? 0 : 1;
  }

  if (VectorMove256Case) {
    const bool Success = CompileVectorMove256Probe(Impl, Thread, Prefix);
    if (!Success) {
      std::remove(ModulePath.c_str());
      std::remove(ManifestPath.c_str());
    }
    Context->DestroyThread(Thread);
    Context.reset();
    FEXCore::Config::Shutdown();
    return Success ? 0 : 1;
  }

  static FEXCore::Core::CPUState::gdt_segment GDT[32] {};
  auto* Frame = Thread->CurrentFrame;
  Frame->State.rip = GuestEntry;
  Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT] = GDT;
  Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = GDT;
  Frame->State.cs_idx = FEXCore::Core::CPUState::DEFAULT_USER_CS << 3;
  auto* CodeSegment = FEXCore::Core::CPUState::GetSegmentFromIndex(Frame->State, Frame->State.cs_idx);
  FEXCore::Core::CPUState::SetGDTBase(CodeSegment, 0);
  FEXCore::Core::CPUState::SetGDTLimit(CodeSegment, 0xfffff);
  Frame->State.cs_cached = FEXCore::Core::CPUState::CalculateGDTBase(*CodeSegment);
  CodeSegment->L = 1;
  CodeSegment->D = 0;

  Thread->FrontendDecoder->SetupDecodeInstructionsAtEntry(Thread, GuestEntry, 32);
  auto Generated = Impl->GenerateIR(Thread, GuestEntry, false, 32);
  if (!Generated.IRView) {
    std::fprintf(stderr, "GenerateIR returned no postRA IR view\n");
    Context->DestroyThread(Thread);
    return 1;
  }

  const FEXCore::IR::IRListView& IR = *Generated.IRView;
  PrintIR(IR);
  if (AnyBranchCase && IR.GetHeader()->BlockCount < 2) {
    std::fprintf(stderr, "branch probe expected real x86 Jcc decoding to produce multiple IR blocks\n");
    Context->DestroyThread(Thread);
    return 1;
  }
  if (AnyBranchCase) {
    bool SawBranch = false;
    bool BranchFormsMatchExpected = true;
    for (auto [BlockNode, BlockHeader] : IR.GetBlocks()) {
      (void)BlockHeader;
      for (auto [CodeNode, Op] : IR.GetCode(BlockNode)) {
        if (Op->Op != FEXCore::IR::IROps::OP_CONDJUMP) {
          continue;
        }
        SawBranch = true;
        const auto* Jump = IR.GetOp<FEXCore::IR::IROp_CondJump>(CodeNode);
        if (FoldBranchCase) {
          BranchFormsMatchExpected &= !Jump->FromNZCV && Jump->CompareSize == FEXCore::IR::OpSize::i32Bit;
        } else {
          BranchFormsMatchExpected &= Jump->FromNZCV;
        }
      }
    }
    if (!SawBranch || !BranchFormsMatchExpected) {
      std::fprintf(stderr, "real postRA IR did not preserve the expected %s Jcc form\n",
                   FoldBranchCase ? "folded i32 comparison" : "NZCV-backed");
      Context->DestroyThread(Thread);
      return 1;
    }
  }
  if (!IR.PostRA()) {
    std::fprintf(stderr, "GenerateIR returned IR before register allocation\n");
    Context->DestroyThread(Thread);
    return 1;
  }

  CodeEmitter::ModuleBuilder Builder;
  const auto SystemImports = AddSystemImports(Builder, IR, ELFCase ? ELF.MemoryPages() : 1);
  if (!SystemImports) {
    Context->DestroyThread(Thread);
    return 1;
  }
  const auto Compilation = FEXCore::CPU::CompileWasm64IR(IR, GuestEntry, false, std::nullopt, *SystemImports);
  if (!WriteModule(Builder, ModulePath, Compilation)) {
    std::fprintf(stderr, "could not write generated Wasm module to %s\n", ModulePath.c_str());
    Context->DestroyThread(Thread);
    return 1;
  }

  const uint64_t SyscallRIP = ELFCase ? 0
    : GuestEntry + (BranchCase ? 22 : FoldBranchCase ? 25 : MemoryCase ? GuestSyscallOffset : 5);
  const uint64_t NextRIP = ELFCase ? 0 : GuestEntry + Program.size();
  if (!WriteManifest(ManifestPath, Compilation.GuestEntry, SyscallRIP, NextRIP, IR.GetHeader()->BlockCount, Generated.TotalInstructions,
                     Generated.TotalInstructionsLength, MemoryCase, AnyBranchCase, FoldBranchCase, MemoryCase ? GuestDataOffset : 0,
                     GuestMemoryValue, *Frame, ELFCase ? &ELF : nullptr)) {
    std::fprintf(stderr, "could not write frame manifest to %s\n", ManifestPath.c_str());
    Context->DestroyThread(Thread);
    return 1;
  }

  std::fprintf(stderr, "wrote %s and %s\n", ModulePath.c_str(), ManifestPath.c_str());
  Context->DestroyThread(Thread);
  Context.reset();
  FEXCore::Config::Shutdown();
  return 0;
}
