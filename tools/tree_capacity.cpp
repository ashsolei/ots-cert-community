// Standalone exact check: g++ -std=c++17 -O2 tools/tree_capacity.cpp -o /tmp/tree-capacity
// Uses Boost's cpp_int when installed, otherwise uses bounded exact integers
// (all coefficients here count subsets of the 32^64 possible level vectors).
#include <algorithm>
#include <array>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <stdexcept>
#include <vector>

#if __has_include(<boost/multiprecision/cpp_int.hpp>)
#include <boost/multiprecision/cpp_int.hpp>
using Big = boost::multiprecision::cpp_int;
void add_scaled(Big &dest, const Big &x, std::uint64_t m) { dest += x * m; }
#else
struct Big {
    static constexpr std::uint32_t base = 1'000'000'000;
    std::array<std::uint32_t, 11> digits{};  // 99 decimal digits > log10(2^320)
    Big(unsigned x = 0) { digits.back() = x; }
    friend bool operator<(const Big &x, const Big &y) { return x.digits < y.digits; }
    friend std::ostream &operator<<(std::ostream &os, const Big &x) {
        auto i = std::find_if(x.digits.begin(), x.digits.end(), [](auto d) { return d != 0; });
        if (i == x.digits.end()) return os << '0';
        os << *i++;
        const auto old_fill = os.fill('0');
        while (i != x.digits.end()) os << std::setw(9) << *i++;
        os.fill(old_fill);
        return os;
    }
};

// Add x*m by splitting m into base-10^9 digits. Each intermediate fits
// uint64_t; never discard a carry (even if future parameters are changed).
void add_scaled(Big &dest, const Big &x, std::uint64_t m) {
    for (int shift = 0; m; ++shift, m /= Big::base) {
        const auto term = m % Big::base;
        if (!term) continue;
        std::uint64_t carry = 0;
        for (int j = static_cast<int>(x.digits.size()) - 1; j >= 0; --j) {
            std::uint64_t v = x.digits[j] * term + carry;
            if (j < shift) {
                if (v) throw std::overflow_error("exact integer too large");
                continue;
            }
            v += dest.digits[j - shift];
            dest.digits[j - shift] = v % Big::base;
            carry = v / Big::base;
        }
        if (carry) throw std::overflow_error("exact integer too large");
    }
}
#endif

// Independent of the Python subtree-product recurrence: append one leaf at
// a time. After a zero, discount each complete aligned zero interval ending
// here: every such binary merge replaces two blocks by one. Do NOT discard
// an over-budget prefix, since a future merge can lower its cost.
using State = std::array<int, 3>;  // positive leaves, blocks, trailing zeros
using Histogram = std::map<State, std::uint64_t>;
Histogram count_masks(int leaves, bool anchored) {
    Histogram dp{{{0, 0, 0}, 1}};
    for (int end = 1; end <= leaves; ++end) {
        Histogram next;
        for (auto [state, count] : dp) {
            auto [k, b, z] = state;
            next[{k + 1, b + 1, 0}] += count;
            if (anchored && end == 1) continue;
            ++b;
            ++z;
            for (int w = 2; w <= z && end % w == 0; w *= 2) --b;
            next[{k, b, z}] += count;
        }
        dp.swap(next);
    }
    // At fixed k the total is at most C(64,32), strictly below 2^64.
    return dp;
}

std::vector<Big> capacities(const Histogram &masks, bool anchored, int budget, int top) {
    std::array<std::uint64_t, 65> weights{};
    for (auto [state, count] : masks) {
        auto [k, b, z] = state;
        if (b <= budget) weights[k - anchored] += count;
    }
    // assignments[s] is [x^s] (x + ... + x^31)^p. Use direct convolution,
    // independent of the Python codec's cumulative-count and indexing code.
    std::vector<Big> totals(top + 1), assignments(top + 1);
    assignments[0] = 1;
    for (int p = 0; p <= 64 - anchored; ++p) {
        for (int s = p; s <= std::min(top, 31 * p); ++s)
            add_scaled(totals[s], assignments[s], weights[p]);
        std::vector<Big> next(top + 1);
        for (int s = p; s <= std::min(top, 31 * p); ++s)
            for (int v = 1; v <= 31 && s + v <= top; ++v)
                add_scaled(next[s + v], assignments[s], 1);
        assignments.swap(next);
    }
    return totals;
}

int main() {
    Big target = 1;
    for (int i = 0; i < 256; ++i) {
        Big addend = target;
        add_scaled(target, addend, 1);
    }
    std::cout << "target=2^256=" << target << '\n';
    for (bool anchored : {false, true}) {
        const int expected = anchored ? 574 : 528;
        const auto masks = count_masks(64, anchored);
        const auto counts = capacities(masks, anchored, 56, expected);
        const auto smaller = std::max_element(counts.begin(), counts.end() - 1);
        const auto tighter = capacities(masks, anchored, 55, expected);
        std::cout << (anchored ? "anchored" : "explicit")
                  << " free_sum=" << expected << " total_sum=" << expected + anchored
                  << " blocks<=56 capacity=" << counts.back()
                  << "\n  max of all smaller nonnegative free sums=" << *smaller
                  << " at free_sum=" << (smaller - counts.begin())
                  << "\n  capacity at same sum, blocks<=55: " << tighter.back() << '\n';
        if (!(*smaller < target) || counts.back() < target || !(tighter.back() < target))
            return 1;
    }
}
