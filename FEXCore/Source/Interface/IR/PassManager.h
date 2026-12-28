// SPDX-License-Identifier: MIT
/*
$info$
tags: ir|opts
$end_info$
*/

#pragma once

#include "Interface/IR/IR.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/unordered_map.h>
#include <FEXCore/fextl/vector.h>

#include <concepts>
#include <cstdint>
#include <utility>

namespace FEXCore::Context {
class ContextImpl;
}

namespace FEXCore::IR {
class PassManager;
class IREmitter;

// Invoked by the existing flag pass only after its CFG analysis proves that
// the outgoing NZCV state is dead. A backend can fold the comparison using
// its own branch capabilities while retaining the common liveness analysis.
using DeadFlagBranchFolder = bool (*)(IREmitter*, IRListView&, IROp_CondJump*, Ref);
using IRNormalizer = void (*)(IREmitter*);
using PreRAHookFn = bool (*)(IREmitter*, void*);

class Pass {
public:
  virtual ~Pass() = default;
  virtual void Run(IREmitter* IREmit) = 0;

  void RegisterPassManager(PassManager* _Manager) {
    Manager = _Manager;
  }

protected:
  PassManager* Manager {};
};

class PassManager final {
public:
  explicit PassManager(Context::ContextImpl* CTX) {
    AddDefaultPasses(CTX);
  }

  // Executes all of the passes added to the manager.
  // If assertions are enabled, this will also run all validation passes.
  void Run(IREmitter* IREmit, bool IsX86Guest = true);

  bool IsX86GuestMode() const noexcept {
    return CurrentRunIsX86Guest;
  }

  // Inserts a new pass into the manager, optionally also assigning a name to it
  // for use in the lookup functions,
  Pass* InsertPass(fextl::unique_ptr<Pass> Pass, const fextl::string& Name = "");
  Pass* InsertPassBefore(fextl::unique_ptr<Pass> Pass, const fextl::string& BeforeName);

  // Whether or not a pass with the given name is within the manager.
  bool HasPass(const fextl::string& Name) const {
    return NameToPassMaping.contains(Name);
  }

  // Retrieves a pass from the manager that has the given name assigned to it.
  // Will return nullptr if the pass doesn't exist.
  template<std::derived_from<Pass> T>
  T* GetPass(const fextl::string& Name) {
    return dynamic_cast<T*>(GetPass(Name));
  }
  Pass* GetPass(const fextl::string& Name) {
    const auto Iter = NameToPassMaping.find(Name);
    if (Iter == NameToPassMaping.end()) {
      return nullptr;
    }
    return Iter->second;
  }

  // Finalizes the pass manager state and assumes no other passes will be added after called.
  // This will reorganize the execution order of the passes if necessary.
  void Finalize();

  void SetDeadFlagBranchFolder(DeadFlagBranchFolder Folder) {
    BranchFolder = Folder;
  }

  DeadFlagBranchFolder GetDeadFlagBranchFolder() const {
    return BranchFolder;
  }

  void SetIRNormalizer(IRNormalizer Normalizer) {
    NormalizeIR = Normalizer;
  }

  void SetNonX86IRNormalizer(IRNormalizer Normalizer) {
    NormalizeNonX86IR = Normalizer;
  }

  // Optional pre-RA short-circuit hook invoked immediately before "RA" (after
  // normalization, optimization, and any backend pass inserted before "RA").
  // Returning true stops PassManager::Run cleanly before RA so the caller can
  // consume the valid pre-RA IR view; returning false continues straight into
  // RA on the exact same IREmitter with zero re-decode.
  void SetPreRAHook(PreRAHookFn Hook, void* UserData = nullptr) noexcept {
    PreRAHook = Hook;
    PreRAHookUserData = UserData;
  }

  bool LastRunShortCircuitedBeforeRA() const noexcept {
    return LastRunShortCircuited;
  }

  uint64_t GetRARunCount() const noexcept {
    return RARunCount;
  }

  uint64_t GetPreRAShortCircuitCount() const noexcept {
    return PreRAShortCircuitCount;
  }

  uint64_t GetPreRAHookInvokeCount() const noexcept {
    return PreRAHookInvokeCount;
  }

private:
  DeadFlagBranchFolder BranchFolder {};
  IRNormalizer NormalizeIR {};
  IRNormalizer NormalizeNonX86IR {};
  Pass* X87StackOptPass {};
  Pass* RAPass {};
  PreRAHookFn PreRAHook {};
  void* PreRAHookUserData {};
  bool LastRunShortCircuited {false};
  uint64_t RARunCount {0};
  uint64_t PreRAShortCircuitCount {0};
  uint64_t PreRAHookInvokeCount {0};
  bool CurrentRunIsX86Guest {true};
  void AddDefaultPasses(Context::ContextImpl* ctx);

  using PassArrayType = fextl::vector<fextl::unique_ptr<Pass>>;
  PassArrayType::iterator InsertAt(PassArrayType::iterator pos, fextl::unique_ptr<Pass> Pass);

  PassArrayType Passes;
  fextl::unordered_map<fextl::string, Pass*> NameToPassMaping;

#if defined(ASSERTIONS_ENABLED) && ASSERTIONS_ENABLED
  fextl::vector<fextl::unique_ptr<Pass>> ValidationPasses;
  void InsertValidationPass(fextl::unique_ptr<Pass> Pass, const fextl::string& Name = "");
#endif

  void AttemptNameMapping(const fextl::string& Name, Pass* NewPass);

  FEX_CONFIG_OPT(Is64BitMode, IS64BIT_MODE);
  FEX_CONFIG_OPT(PassManagerDumpIR, PASSMANAGERDUMPIR);
};
} // namespace FEXCore::IR
