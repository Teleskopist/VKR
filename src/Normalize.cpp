#include "../include/Normalize.hpp"

MinMaxNormalizer::MinMaxNormalizer(size_t dim)
    : min_(dim, std::numeric_limits<double>::max()),
      max_(dim, std::numeric_limits<double>::lowest())
{}

void MinMaxNormalizer::observe(const std::vector<double>& x)
{
    for (size_t i = 0; i < x.size(); ++i) {
        if (x[i] < min_[i]) min_[i] = x[i];
        if (x[i] > max_[i]) max_[i] = x[i];
    }
}

std::vector<double> MinMaxNormalizer::normalize(const std::vector<double>& x) const
{
    std::vector<double> out(x.size());
    for (size_t i = 0; i < x.size(); ++i) {
        if (max_[i] > min_[i])
            out[i] = (x[i] - min_[i]) / (max_[i] - min_[i]);
        else
            out[i] = 0.0;
    }
    return out;
}