#pragma once

// Minimal No-CRT compatible obfuscation stub
// This avoids including <string> or other STL headers that require CRT.

// TODO: Replace with compile-time XOR template if needed later.
#define OBF(str) str
