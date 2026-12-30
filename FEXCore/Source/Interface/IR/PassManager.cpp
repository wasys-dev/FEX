// SPDX-License-Identifier: MIT
/*
$info$
meta: ir|opts ~ IR to IR Optimization
tags: ir|opts
desc: Defines which passes are run, and runs them
$end_info$
*/

#include "Interface/Context/Context.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/Passes.h"
#include "Interface/IR/Passes/RegisterAllocationPass.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/Profiler.h>
#include <ctime>

extern "C" {
uint64_t z3p_norm = 0, z3p_p[8] = {}, z3p_p_n[8] = {};
uint64_t z3p_reset = 0, z3p_decode = 0, z3p_opdisp = 0, z3p_passmgr = 0, z3p_genir = 0;
uint64_t z3p_calls = 0, z3p_blocks = 0, z3p_insts = 0, z3p_ops = 0;
}
static inline uint64_t Z3NowNs() noexcept {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return uint64_t(ts.tv_sec) * 1000000000ULL + uint64_t(ts.tv_nsec);
}

namespace FEXCore::IR {
class IREmitter;

void PassManager::Finalize() {
  if (!PassManagerDumpIR()) {
    // Not configured to dump any IR, just return.
    return;
  }

  auto it = Passes.begin();
  // Walk the passes and add them where asked.
  if (PassManagerDumpIR() & FEXCore::Config::PassManagerDumpIR::BEFOREOPT) {
    // Insert at the start.
    it = InsertAt(it, Debug::CreateIRDumper());
    ++it; // Skip what we inserted.
  }

  if ((PassManagerDumpIR() & FEXCore::Config::PassManagerDumpIR::BEFOREPASS) ||
      (PassManagerDumpIR() & FEXCore::Config::PassManagerDumpIR::AFTERPASS)) {

    bool SkipFirstBefore = PassManagerDumpIR() & FEXCore::Config::PassManagerDumpIR::BEFOREOPT;
    for (; it != Passes.end();) {
      if (PassManagerDumpIR() & FEXCore::Config::PassManagerDumpIR::BEFOREPASS) {
        if (SkipFirstBefore) {
          // If we need to skip the first one, then continue.
          SkipFirstBefore = false;
          ++it;
          continue;
        }

        // Insert before
        it = InsertAt(it, Debug::CreateIRDumper());
        ++it; // Skip what we inserted.
      }

      ++it; // Skip current pass.
      if (PassManagerDumpIR() & FEXCore::Config::PassManagerDumpIR::AFTERPASS) {
        // Insert after
        it = InsertAt(it, Debug::CreateIRDumper());
        ++it; // Skip what we inserted.
      }
    }
  }
  if (PassManagerDumpIR() & FEXCore::Config::PassManagerDumpIR::AFTEROPT) {
    if (!(PassManagerDumpIR() & FEXCore::Config::PassManagerDumpIR::AFTERPASS)) {
      // Insert final IRDumper.
      InsertAt(Passes.end(), Debug::CreateIRDumper());
    }
  }
}

void PassManager::AddDefaultPasses(Context::ContextImpl* ctx) {
  FEX_CONFIG_OPT(DisablePasses, O0);

  // We only specifically disable optimization passes if desired, as IR output should
  // still be well-formed regardless of the modifications made to it.
  if (!DisablePasses()) {
    X87StackOptPass = InsertPass(CreateX87StackOptimizationPass(ctx->HostFeatures, ctx->Config.Is64BitMode ? IR::OpSize::i64Bit : IR::OpSize::i32Bit), "X87StackOpt");
    InsertPass(CreateDeadFlagCalculationEliminination());
  }

  InsertPass(IR::CreateRegisterAllocationPass(&ctx->CPUID), "RA");

#if defined(ASSERTIONS_ENABLED) && ASSERTIONS_ENABLED
  InsertValidationPass(Validation::CreateIRValidation(), "IRValidation");
#endif
}

Pass* PassManager::InsertPass(fextl::unique_ptr<Pass> Pass, const fextl::string& Name) {
  auto* PassPtr = InsertAt(Passes.end(), std::move(Pass))->get();
  AttemptNameMapping(Name, PassPtr);
  return PassPtr;
}

Pass* PassManager::InsertPassBefore(fextl::unique_ptr<Pass> Pass, const fextl::string& BeforeName) {
  const auto* Before = GetPass(BeforeName);
  if (Before == nullptr) {
    return nullptr;
  }
  for (auto It = Passes.begin(); It != Passes.end(); ++It) {
    if (It->get() == Before) {
      return InsertAt(It, std::move(Pass))->get();
    }
  }
  return nullptr;
}

PassManager::PassArrayType::iterator PassManager::InsertAt(PassArrayType::iterator pos, fextl::unique_ptr<Pass> Pass) {
  Pass->RegisterPassManager(this);
  return Passes.insert(pos, std::move(Pass));
}

#if defined(ASSERTIONS_ENABLED) && ASSERTIONS_ENABLED
void PassManager::InsertValidationPass(fextl::unique_ptr<Pass> Pass, const fextl::string& Name) {
  Pass->RegisterPassManager(this);
  auto* PassPtr = ValidationPasses.emplace_back(std::move(Pass)).get();
  AttemptNameMapping(Name, PassPtr);
}
#endif

void PassManager::Run(IREmitter* IREmit, bool IsX86Guest) {
  FEXCORE_PROFILE_SCOPED("PassManager::Run");
  CurrentRunIsX86Guest = IsX86Guest;

  // Architecture normalization needs SSA identities before optimization and
  // register allocation can discard them.
  const uint64_t _tn0 = Z3NowNs();
  if (IsX86Guest) {
    if (NormalizeIR) {
      NormalizeIR(IREmit);
    }
  } else if (NormalizeNonX86IR) {
    NormalizeNonX86IR(IREmit);
  } else if (NormalizeIR) {
    NormalizeIR(IREmit);
  }
  z3p_norm += (Z3NowNs() - _tn0);

  size_t _pi = 0;
  for (const auto& Pass : Passes) {
    if (!IsX86Guest && Pass.get() == X87StackOptPass) {
      ++_pi;
      continue;
    }
    const uint64_t _tp0 = Z3NowNs();
    Pass->Run(IREmit);
    if (_pi < 8U) {
      z3p_p[_pi] += (Z3NowNs() - _tp0);
      ++z3p_p_n[_pi];
    }
    ++_pi;
  }

#if defined(ASSERTIONS_ENABLED) && ASSERTIONS_ENABLED
  for (const auto& Pass : ValidationPasses) {
    Pass->Run(IREmit);
  }
#endif
}

void PassManager::AttemptNameMapping(const fextl::string& Name, Pass* NewPass) {
  if (Name.empty()) {
    // Empty name is a 'don't care' case. e.g. Passes that just need to run,
    // but don't need to be actively looked up.
    return;
  }

  const auto Result = NameToPassMaping.emplace(Name, NewPass);
  LOGMAN_THROW_A_FMT(Result.second, "Tried to insert pass with name '{}'. But name is already used", Name);
}
} // namespace FEXCore::IR
