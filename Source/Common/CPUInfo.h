// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>

namespace FEX::CPUInfo {
/**
 * @brief Calculate the number of CPUs in the system regardless of affinity mask.
 *
 * @return The configured CPU count, or zero if Linux exposes no count.
 */
uint32_t CalculateNumberOfCPUs();
} // namespace FEX::CPUInfo
