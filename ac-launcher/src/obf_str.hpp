#pragma once

// Modular string obfuscation (xorstr-style, our own implementation).
// Generic macros: obf(str), obf_(str). Use obf_("...") or obf_(L"...") at any call site.
// Debug: OBF_(s) = (s). Release: OBF_(s) = obf_(s).

#if defined(_M_IX86) || defined(_M_X64) || defined(__amd64__) || defined(__i386__)
#include <immintrin.h>
#else
#error "obf_str: x86/x64 only (SSE2)"
#endif

#include <cstdint>
#include <cstddef>
#include <utility>
#include <type_traits>

#ifdef _MSC_VER
#define OBF_FORCEINLINE __forceinline
#else
#define OBF_FORCEINLINE __attribute__((always_inline)) inline
#endif

#define obf(str) \
    ::obf::obf_string( \
        []() { return str; }, \
        std::integral_constant<std::size_t, sizeof(str) / sizeof(*(str))>{}, \
        std::make_index_sequence<::obf::detail::buf_size<sizeof(str)>()>{} \
    )
#define obf_(str) obf(str).crypt_get()

#ifdef _DEBUG
#define OBF_(s) (s)
#else
#define OBF_(s) obf_(s)
#endif

// Compatibility Alias for recent code changes
#define OBF(s) OBF_(s)

namespace obf {

namespace detail {

    // number of uint64_t blocks for 16-byte-aligned storage (SSE).
    template <std::size_t ByteSize>
    OBF_FORCEINLINE constexpr std::size_t buf_size() {
        return ((ByteSize / 16) + (ByteSize % 16 != 0)) * 2u;
    }

    // our own key derivation (not jm key4/key8): __TIME__ hash + index.
    template <std::uint32_t Seed>
    OBF_FORCEINLINE constexpr std::uint32_t seed4() noexcept {
        std::uint32_t v = Seed;
        for (char c : __TIME__)
            v = static_cast<std::uint32_t>((v * 31u + static_cast<unsigned char>(c)) ^ 0x9e3779b9u);
        return v;
    }

    template <std::size_t I>
    OBF_FORCEINLINE constexpr std::uint64_t key8() {
        constexpr auto a = seed4<0x84222325u + static_cast<std::uint32_t>(I)>();
        constexpr auto b = seed4<a>();
        return (static_cast<std::uint64_t>(a) << 32) | b;
    }

    template <std::size_t N, class CharT>
    OBF_FORCEINLINE constexpr std::uint64_t
    load_xored8(std::uint64_t key, std::size_t idx, const CharT* str) noexcept {
        using utype = typename std::make_unsigned<CharT>::type;
        constexpr std::size_t vsz = sizeof(CharT);
        constexpr std::size_t per8 = 8u / vsz;

        std::uint64_t val = key;
        for (std::size_t i = 0; i < per8 && i + idx * per8 < N; ++i)
            val ^= (std::uint64_t{static_cast<utype>(str[i + idx * per8])}
                    << ((i % per8) * 8u * vsz));
        return val;
    }

    OBF_FORCEINLINE std::uint64_t load_from_reg(std::uint64_t x) noexcept {
#if defined(__clang__) || defined(__GNUC__)
        asm("" : "=r"(x) : "0"(x) :);
        return x;
#else
        volatile std::uint64_t v = x;
        return v;
#endif
    }
      
} // namespace detail

template <class CharT, std::size_t Size, class Keys, class Indices>
struct obf_string;

template <class CharT, std::size_t Size, std::uint64_t... Keys, std::size_t... Indices>
struct obf_string<CharT, Size, std::integer_sequence<std::uint64_t, Keys...>, std::index_sequence<Indices...>> {
    static constexpr std::size_t alignment = 16;
    alignas(alignment) std::uint64_t _storage[sizeof...(Keys)];

public:
    using value_type = CharT;
    using size_type = std::size_t;
    using pointer = CharT*;
    using const_pointer = const CharT*;

    template <class L>
    OBF_FORCEINLINE obf_string(L l, std::integral_constant<std::size_t, Size>, std::index_sequence<Indices...>) noexcept
        : _storage{detail::load_from_reg(
            std::integral_constant<std::uint64_t, detail::load_xored8<Size>(Keys, Indices, l())>::value)...} {}

    OBF_FORCEINLINE constexpr size_type size() const noexcept { return Size - 1; }

    OBF_FORCEINLINE void crypt() noexcept {
        alignas(alignment) std::uint64_t keys[]{detail::load_from_reg(Keys)...};
        ((Indices >= sizeof(_storage) / 16 ? static_cast<void>(0)
          : _mm_store_si128(
                reinterpret_cast<__m128i*>(_storage) + Indices,
                _mm_xor_si128(
                    _mm_load_si128(reinterpret_cast<const __m128i*>(_storage) + Indices),
                    _mm_load_si128(reinterpret_cast<const __m128i*>(keys) + Indices)))),
         ...);
    }

    OBF_FORCEINLINE const_pointer get() const noexcept {
        return reinterpret_cast<const_pointer>(_storage);
    }
    OBF_FORCEINLINE pointer get() noexcept { return reinterpret_cast<pointer>(_storage); }

    OBF_FORCEINLINE pointer crypt_get() noexcept {
        alignas(alignment) std::uint64_t keys[]{detail::load_from_reg(Keys)...};
        ((Indices >= sizeof(_storage) / 16 ? static_cast<void>(0)
          : _mm_store_si128(
                reinterpret_cast<__m128i*>(_storage) + Indices,
                _mm_xor_si128(
                    _mm_load_si128(reinterpret_cast<const __m128i*>(_storage) + Indices),
                    _mm_load_si128(reinterpret_cast<const __m128i*>(keys) + Indices)))),
         ...);
        return reinterpret_cast<pointer>(_storage);
    }
};

template <class L, std::size_t Size, std::size_t... Indices>
obf_string(L l, std::integral_constant<std::size_t, Size>, std::index_sequence<Indices...>)
    -> obf_string<
        std::remove_const_t<std::remove_reference_t<decltype(l()[0])>>,
        Size,
        std::integer_sequence<std::uint64_t, detail::key8<Indices>()...>,
        std::index_sequence<Indices...>>;

} // namespace obf
