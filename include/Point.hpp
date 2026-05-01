#pragma once
#include <vector>

struct Point {
    std::vector<double> x;
    double timestamp;
    std::string label;  // ТОЛЬКО для анализа

    Point(const std::vector<double>& features, double ts)
        : x(features), timestamp(ts) {}
    Point() : timestamp(0.0) {}
};
