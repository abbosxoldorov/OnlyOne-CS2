#pragma once
#include <windows.h>
#include <cstdint>

namespace memory_obfuscator {
    // Performs one offset-key and auth-shard rotation step.
    void StepObfuscator();
}
