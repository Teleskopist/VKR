#include <vector>
#include <limits>
#include <cstddef>

class MinMaxNormalizer {
public:
    explicit MinMaxNormalizer(size_t dim);

    void observe(const std::vector<double>& x);
    std::vector<double> normalize(const std::vector<double>& x) const;

private:
    std::vector<double> min_;
    std::vector<double> max_;
};