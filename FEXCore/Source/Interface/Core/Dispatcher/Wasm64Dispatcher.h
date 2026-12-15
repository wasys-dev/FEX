// SPDX-License-Identifier: MIT
#pragma once
#ifndef WASM64_DISPATCHER_H_INCLUDED
#define WASM64_DISPATCHER_H_INCLUDED

#include <FEXCore/fextl/memory.h>

#include <cstdint>

namespace FEXCore {
struct SignalDelegatorConfig;
namespace Context {
class ContextImpl;
}
namespace Core {
struct CpuStateFrame;
struct InternalThreadState;
} // namespace Core
namespace CPU {
inline constexpr uint32_t WasmDispatchBudget = 32768;
class Dispatcher final {
public:
  explicit Dispatcher(Context::ContextImpl* Context);
  ~Dispatcher();

  static fextl::unique_ptr<Dispatcher> Create(Context::ContextImpl* Context);
  void InitThreadPointers(Core::InternalThreadState* Thread);
  void ExecuteDispatch(Core::CpuStateFrame* Frame);
  void ExecuteJITCallback(Core::CpuStateFrame* Frame, uint64_t RIP);
  uint64_t ExecuteSignalHandler(Core::CpuStateFrame* Frame);
  uint64_t GetExitFunctionLinkerAddress() const { return 0; }
  SignalDelegatorConfig MakeSignalDelegatorConfig() const;

private:
  Context::ContextImpl* CTX;
};
} // namespace CPU
} // namespace FEXCore

#endif // WASM64_DISPATCHER_H_INCLUDED
