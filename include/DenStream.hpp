#pragma once
#include <vector>
#include "MicroCluster.hpp"
#include "Parameters.hpp"

// Результат обработки одной точки
struct AssignResult {
    int  cluster_id;   // 0..999 — p-кластер, >=1000 — o-кластер, -1 — ошибка/не назначен
    bool is_potential; // true → p-кластер; false → o-кластер
};

class DenStream {
public:
    explicit DenStream(const DenStreamParams& params);

    // Обработать точку и вернуть назначение кластера
    AssignResult process(const Point& p);

    const std::vector<MicroCluster>& getPotentialClusters() const;
    const std::vector<MicroCluster>& getOutlierClusters() const;

private:
    DenStreamParams params;

    std::vector<MicroCluster> p_clusters;
    std::vector<MicroCluster> o_clusters;

    int next_p_id = 0;  // счётчик p-кластеров
    int next_o_id = 0;  // счётчик o-кластеров

    // Возвращает id кластера куда добавлена точка, иначе -1
    int mergeInto(std::vector<MicroCluster>& clusters, const Point& p, bool is_p);
    void cleanup(double current_time);
};
