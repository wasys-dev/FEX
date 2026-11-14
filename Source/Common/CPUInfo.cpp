// SPDX-License-Identifier: MIT
#include <FEXHeaderUtils/Filesystem.h>

#include <fmt/compile.h>
#include <fmt/format.h>

#include <cstddef>
#include <cstdint>
#ifdef _WIN32
#include <thread>
#else
#include <linux/limits.h>
#include <unistd.h>
#endif

namespace FEX::CPUInfo {
#ifndef _WIN32
uint32_t CalculateNumberOfCPUs() {
  constexpr auto parse_string = FMT_COMPILE("/sys/devices/system/cpu/cpu{}");
  constexpr auto max_parse_size = ::fmt::formatted_size(parse_string, UINT32_MAX);
  char Tmp[max_parse_size];
  size_t CPUs {};

  for (;;) {
    auto Size = fmt::format_to_n(Tmp, max_parse_size, parse_string, CPUs);
    Tmp[Size.size] = 0;
    if (!FHU::Filesystem::Exists(Tmp)) {
      break;
    }
    ++CPUs;
  }

  if (CPUs != 0) {
    return static_cast<uint32_t>(CPUs);
  }

  // sysfs can be unavailable in minimal containers. Use the kernel's
  // configured CPU count if it is available; report unknown rather than
  // inventing a one-core topology when neither source provides a value.
  const long ConfiguredCPUs = sysconf(_SC_NPROCESSORS_CONF);
  if (ConfiguredCPUs <= 0 ||
      static_cast<unsigned long>(ConfiguredCPUs) > UINT32_MAX) {
    return 0;
  }
  return static_cast<uint32_t>(ConfiguredCPUs);
}
#else
uint32_t CalculateNumberOfCPUs() {
  // May not return correct number of cores if some are parked.
  return std::thread::hardware_concurrency();
}
#endif
} // namespace FEX::CPUInfo
